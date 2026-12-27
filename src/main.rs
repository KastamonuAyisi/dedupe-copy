//! dedupe-copy — find duplicate files by SHA-256 content hash.
//!
//! The tool scans one or more directories, hashes every regular file with
//! SHA-256 and groups files that have byte-identical content. For each group
//! the shallowest path is kept and the rest are listed as removable copies.
//!
//! Design guarantees (by construction, no exceptions):
//!   * 100% local: no network sockets, no HTTP client, no DNS lookups.
//!   * Read-only: the binary contains no code path that deletes or renames
//!     files. It only reports what could be removed.
//!   * No subprocesses: nothing is spawned, no external command is executed.
//!   * No credentials, tokens or endpoints are stored anywhere.
//!   * Only the Rust standard library is used (zero dependencies).

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "\
dedupe-copy — find duplicate files by SHA-256 content hash

USAGE:
    dedupe-copy [OPTIONS] <DIR|FILE>...

OPTIONS:
    --delete-on-confirm   Show an interactive confirmation prompt and print a
                          removal plan (dry run: nothing is ever deleted).
    -h, --help            Show this help text and exit.
    -V, --version         Show version and exit.

NOTES:
    * Files are hashed with SHA-256 (streamed in 64 KiB chunks).
    * Duplicates are grouped by (size, SHA-256) so the result is exact.
    * In every group the shallowest path (fewest components, then
      lexicographic) is KEPT; the remaining paths are REMOVABLE candidates.
    * This tool never deletes, moves or modifies files. Removal is manual.
";

const CHUNK_SIZE: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// SHA-256 (self-contained, standard library only)
// ---------------------------------------------------------------------------

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const INITIAL_STATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// Streaming SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Sha256 {
            state: INITIAL_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_len: 0,
        }
    }

    /// Feed more bytes into the hasher.
    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);

        // Finish a partially filled block first.
        if self.buffer_len > 0 {
            let space = 64 - self.buffer_len;
            let take = space.min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];
            if self.buffer_len == 64 {
                let block = self.buffer;
                compress(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        // Consume full blocks straight from the input slice.
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            compress(&mut self.state, &block);
            data = &data[64..];
        }

        // Keep the tail for the next call.
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    /// Apply SHA-256 padding and return the 32-byte digest.
    pub fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);

        // 0x80 separator, then zeros until 56 bytes are buffered, then length.
        self.update(&[0x80]);
        while self.buffer_len != 56 {
            self.update(&[0x00]);
        }
        self.update(&bit_len.to_be_bytes());

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    /// Convenience helper: hash a byte slice in one call.
    pub fn digest(data: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(data);
        h.finalize()
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Sha256::new()
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for i in 0..16 {
        w[i] = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn to_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for byte in bytes {
        s.push(HEX[(byte >> 4) as usize] as char);
        s.push(HEX[(byte & 0x0f) as usize] as char);
    }
    s
}

// ---------------------------------------------------------------------------
// Scanning & grouping
// ---------------------------------------------------------------------------

/// A group of files that share the exact same bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DupGroup {
    /// SHA-256 of the content, lowercase hex.
    pub hash: String,
    /// Size of every file in the group, in bytes.
    pub size: u64,
    /// All paths in the group, sorted lexicographically.
    pub files: Vec<PathBuf>,
}

impl DupGroup {
    /// The copy that should be kept (shallowest path, then lexicographic).
    pub fn keep(&self) -> &Path {
        &self.files[0]
    }

    /// Copies that could be removed.
    pub fn removable(&self) -> &[PathBuf] {
        &self.files[1..]
    }
}

/// Full scan result.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// Number of regular files discovered.
    pub files_scanned: usize,
    /// Number of files that actually had to be hashed (size collisions only).
    pub files_hashed: usize,
    /// Duplicate groups, sorted by size (desc) then hash.
    pub groups: Vec<DupGroup>,
    /// Number of I/O or file-type changes that prevented a complete scan.
    pub scan_errors: usize,
}

impl Report {
    pub fn removable_count(&self) -> usize {
        self.groups.iter().map(|g| g.removable().len()).sum()
    }

    pub fn reclaimable_bytes(&self) -> u64 {
        self.groups
            .iter()
            .map(|g| g.size * g.removable().len() as u64)
            .sum()
    }
}

/// Recursively collect regular files below `root`. Symlinks are skipped so the
/// walk can never loop, and unreadable entries are reported on stderr.
pub fn collect_files(root: &Path, out: &mut Vec<PathBuf>) -> usize {
    let mut errors = 0;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => {
                eprintln!("warning: cannot read directory {}: {}", dir.display(), err);
                errors += 1;
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) => {
                    eprintln!("warning: cannot read entry in {}: {}", dir.display(), err);
                    errors += 1;
                    continue;
                }
            };
            let file_type = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) => {
                    eprintln!("warning: cannot inspect {}: {}", entry.path().display(), err);
                    errors += 1;
                    continue;
                }
            };
            if file_type.is_symlink() {
                // Never follow links: avoids cycles and double counting.
                continue;
            } else if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                out.push(entry.path());
            }
        }
    }
    errors
}

/// Stream a file through SHA-256 without loading it fully into memory.
fn hash_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK_SIZE];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hasher.finalize())
}

/// Ordering key used to decide which copy to keep: the shallowest path wins
/// (fewest components), ties are broken lexicographically. Keeping the copy
/// closest to the scan root keeps directory trees intuitive.
fn keep_rank(path: &Path) -> (usize, PathBuf) {
    (path.components().count(), path.to_path_buf())
}

/// Group `files` by (size, SHA-256) and return the duplicate groups.
///
/// Files are first bucketed by size: only buckets with two or more members are
/// hashed, which keeps the scan cheap on large trees. The result is fully
/// deterministic: paths inside a group are sorted, groups are sorted by size
/// descending and then by hash.
pub fn find_duplicates(files: &[PathBuf], hashed_counter: &mut usize, errors: &mut usize) -> Vec<DupGroup> {
    let mut by_size: BTreeMap<u64, Vec<PathBuf>> = BTreeMap::new();
    for path in files {
        let size = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => meta.len(),
            Ok(_) => {
                eprintln!("warning: no longer a regular file: {}", path.display());
                *errors += 1;
                continue;
            }
            Err(err) => {
                eprintln!("warning: cannot inspect {}: {}", path.display(), err);
                *errors += 1;
                continue;
            }
        };
        by_size.entry(size).or_default().push(path.clone());
    }

    let mut groups: Vec<DupGroup> = Vec::new();
    for (size, same_size) in by_size {
        if same_size.len() < 2 {
            continue; // unique size => cannot be a duplicate
        }
        let mut by_hash: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
        for path in same_size {
            *hashed_counter += 1;
            match hash_file(&path) {
                Ok(digest) => by_hash.entry(to_hex(&digest)).or_default().push(path),
                Err(err) => {
                    eprintln!("warning: cannot hash {}: {}", path.display(), err);
                    *errors += 1;
                }
            }
        }
        for (hash, mut members) in by_hash {
            if members.len() < 2 {
                continue;
            }
            members.sort_by(|a, b| keep_rank(a).cmp(&keep_rank(b)).then_with(|| a.cmp(b)));
            groups.push(DupGroup {
                hash,
                size,
                files: members,
            });
        }
    }

    groups.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.hash.cmp(&b.hash)));
    groups
}

/// Scan the given roots and build the report.
pub fn scan(roots: &[PathBuf]) -> Report {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut errors = 0;
    for root in roots {
        match fs::symlink_metadata(root) {
            Ok(meta) if meta.is_dir() => errors += collect_files(root, &mut files),
            Ok(meta) if meta.is_file() => files.push(root.clone()),
            Ok(_) => {}
            Err(err) => {
                eprintln!("warning: cannot access {}: {}", root.display(), err);
                errors += 1;
            }
        }
    }
    // A single directory entry may have several path spellings (e.g. an
    // absolute path and a relative path, or a path containing ..). Counting
    // those spellings as separate copies could recommend removing the only file.
    // Keep the shallowest spelling, then the lexical first spelling, consistent
    // with the existing keep rule. Skip aliases whose identity cannot be resolved.
    files.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });
    let mut canonical_paths = std::collections::BTreeSet::new();
    files.retain(|path| match fs::canonicalize(path) {
        Ok(canonical) => canonical_paths.insert(canonical),
        Err(err) => {
            eprintln!("warning: cannot resolve {}: {}", path.display(), err);
            errors += 1;
            false
        }
    });

    let files_scanned = files.len();
    let mut hashed = 0usize;
    let groups = find_duplicates(&files, &mut hashed, &mut errors);

    Report {
        files_scanned,
        files_hashed: hashed,
        groups,
        scan_errors: errors,
    }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{} B", bytes);
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{:.1} {}", value, UNITS[unit])
}

fn print_report(report: &Report) {
    println!("dedupe-copy — duplicate report (SHA-256)");
    println!(
        "Scanned {} file(s), hashed {} candidate(s).",
        report.files_scanned, report.files_hashed
    );
    println!();

    if report.groups.is_empty() {
        println!("No duplicate files found. Nothing to remove.");
        return;
    }

    for (index, group) in report.groups.iter().enumerate() {
        println!(
            "Group {} — {} — sha256:{}",
            index + 1,
            human_size(group.size),
            group.hash
        );
        println!("  KEEP       {}", group.keep().display());
        for path in group.removable() {
            println!("  REMOVABLE  {}", path.display());
        }
        println!();
    }

    println!(
        "Summary: {} duplicate group(s), {} removable copy(ies), {} reclaimable.",
        report.groups.len(),
        report.removable_count(),
        human_size(report.reclaimable_bytes())
    );
    println!("Reminder: dedupe-copy never deletes files. Review the list, then remove copies yourself.");
}

/// Interactive confirmation step. It only *reports* a removal plan; this binary
/// contains no code that deletes files, so nothing can be lost by accident.
fn confirm_and_plan(report: &Report) -> io::Result<()> {
    if report.groups.is_empty() {
        println!("Nothing to confirm: no duplicates were found.");
        return Ok(());
    }

    println!();
    println!(
        "{} file(s) are marked as removable. This is a dry run: no file will be deleted.",
        report.removable_count()
    );
    print!("Type 'yes' to print the removal plan, anything else to abort: ");
    io::stdout().flush()?;

    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim().eq_ignore_ascii_case("yes") {
        println!();
        println!("Removal plan (dry run — nothing was deleted):");
        for group in &report.groups {
            println!("  keep      {}", group.keep().display());
            for path in group.removable() {
                println!("  would drop {}  ({})", path.display(), human_size(group.size));
            }
        }
        println!();
        println!(
            "Confirmed: {} path(s) listed, {} total. Apply the removal yourself when ready.",
            report.removable_count(),
            human_size(report.reclaimable_bytes())
        );
    } else {
        println!("Aborted. Nothing was deleted.");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
struct Options {
    paths: Vec<PathBuf>,
    delete_on_confirm: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Run(Options),
    Help,
    Version,
}

fn parse_args(args: &[String]) -> Result<Action, String> {
    let mut opts = Options {
        paths: Vec::new(),
        delete_on_confirm: false,
    };

    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Action::Help),
            "-V" | "--version" => return Ok(Action::Version),
            "--delete-on-confirm" => opts.delete_on_confirm = true,
            other if other.starts_with('-') && other.len() > 1 => {
                return Err(format!("unknown option: {}", other));
            }
            other => opts.paths.push(PathBuf::from(other)),
        }
    }

    if opts.paths.is_empty() {
        return Err("at least one directory or file is required".to_string());
    }
    Ok(Action::Run(opts))
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();

    let opts = match parse_args(&raw) {
        Ok(Action::Help) => {
            print!("{}", USAGE);
            return ExitCode::SUCCESS;
        }
        Ok(Action::Version) => {
            println!("dedupe-copy {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Ok(Action::Run(opts)) => opts,
        Err(message) => {
            eprintln!("error: {}", message);
            eprintln!();
            eprint!("{}", USAGE);
            return ExitCode::FAILURE;
        }
    };

    let report = scan(&opts.paths);
    if report.scan_errors != 0 {
        eprintln!("error: scan incomplete ({} error(s)); no removal recommendations printed.", report.scan_errors);
        return ExitCode::FAILURE;
    }
    print_report(&report);

    if opts.delete_on_confirm {
        if let Err(err) = confirm_and_plan(&report) {
            eprintln!("error: cannot read confirmation: {}", err);
            return ExitCode::FAILURE;
        }
    }

    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    /// Fresh scratch directory under the OS temp dir. Test files are left in
    /// place on purpose: this project contains no deletion code at all.
    fn scratch_dir(label: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir()
            .join("dedupe-copy-tests")
            .join(format!("{}-{}-{}", label, std::process::id(), n));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn write_scratch(dir: &Path, name: &str, content: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, content).expect("write scratch file");
        path
    }

    #[test]
    fn scan_does_not_report_the_same_entry_via_distinct_path_spellings() {
        let dir = scratch_dir("alias");
        let sub = dir.join("sub");
        fs::create_dir_all(&sub).unwrap();
        let real = write_scratch(&dir, "sole.txt", b"same bytes");
        let alias = sub.join("..").join("sole.txt");
        assert_ne!(real, alias);
        let report = scan(&[real.clone(), alias.clone(), dir.clone()]);
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.files_hashed, 0);
        assert!(report.groups.is_empty());
        assert_eq!(report.reclaimable_bytes(), 0);

        let copy = write_scratch(&dir, "copy.txt", b"same bytes");
        let report = scan(&[alias, real, copy]);
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.removable_count(), 1);
        assert_eq!(report.reclaimable_bytes(), 10);
    }

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            to_hex(&Sha256::digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&Sha256::digest(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_large_input_matches_vector() {
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            to_hex(&Sha256::digest(&million_a)),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn sha256_streaming_matches_one_shot() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let one_shot = Sha256::digest(&data);

        let mut hasher = Sha256::new();
        for chunk in data.chunks(37) {
            hasher.update(chunk);
        }
        assert_eq!(one_shot, hasher.finalize());

        // Padding boundary cases: 55, 56, 63, 64 and 65 byte inputs.
        for len in [0usize, 1, 55, 56, 57, 63, 64, 65, 127, 128, 129] {
            let buf = vec![0x7bu8; len];
            let mut split = Sha256::new();
            split.update(&buf[..len / 2]);
            split.update(&buf[len / 2..]);
            assert_eq!(
                Sha256::digest(&buf),
                split.finalize(),
                "streaming mismatch for len {}",
                len
            );
        }
    }

    #[test]
    fn finds_only_real_duplicates() {
        let dir = scratch_dir("dupes");
        let a1 = write_scratch(&dir, "a1.txt", b"identical payload");
        let a2 = write_scratch(&dir, "a2.txt", b"identical payload");
        let a3 = write_scratch(&dir, "a3.txt", b"identical payload");
        // Same size, different bytes: must NOT be grouped with the above.
        let b1 = write_scratch(&dir, "b1.txt", b"IDENTICAL PAYLOAD");
        // Unique size: never even hashed.
        let c1 = write_scratch(&dir, "c1.txt", b"totally different length here");

        let mut hashed = 0usize;
        let files = vec![
            a1.clone(),
            a2.clone(),
            a3.clone(),
            b1.clone(),
            c1.clone(),
        ];
        let mut errors = 0;
        let groups = find_duplicates(&files, &mut hashed, &mut errors);
        assert_eq!(errors, 0);

        assert_eq!(groups.len(), 1, "exactly one duplicate group expected");
        let group = &groups[0];
        assert_eq!(group.files.len(), 3);
        assert_eq!(group.size, b"identical payload".len() as u64);
        assert_eq!(group.hash.len(), 64);
        assert_eq!(group.keep(), a1.as_path());
        assert_eq!(group.removable(), &[a2.clone(), a3.clone()]);
        assert_eq!(hashed, 4, "only the 4 same-size files need hashing");
        assert!(!group.files.contains(&b1));
        assert!(!group.files.contains(&c1));
    }

    #[test]
    fn empty_files_are_duplicates_of_each_other() {
        let dir = scratch_dir("empty");
        let e1 = write_scratch(&dir, "e1.bin", b"");
        let e2 = write_scratch(&dir, "e2.bin", b"");
        let other = write_scratch(&dir, "other.bin", b"x");

        let mut hashed = 0usize;
        let mut errors = 0;
        let groups = find_duplicates(&[e1.clone(), e2.clone(), other.clone()], &mut hashed, &mut errors);
        assert_eq!(errors, 0);

        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].size, 0);
        assert_eq!(groups[0].files, vec![e1, e2]);
    }

    #[test]
    fn report_totals_and_recursive_scan() {
        let dir = scratch_dir("scan");
        let nested = dir.join("nested");
        fs::create_dir_all(&nested).expect("create nested dir");

        write_scratch(&dir, "one.dat", b"0123456789");
        write_scratch(&nested, "two.dat", b"0123456789");
        write_scratch(&nested, "three.dat", b"0123456789");
        write_scratch(&dir, "unique.dat", b"something else entirely");

        let report = scan(&[dir.clone()]);

        assert_eq!(report.files_scanned, 4);
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.removable_count(), 2);
        assert_eq!(report.reclaimable_bytes(), 20);
        assert_eq!(report.groups[0].files.len(), 3);
        assert_eq!(report.groups[0].keep(), dir.join("one.dat").as_path());
        assert_eq!(
            report.groups[0].removable(),
            &[nested.join("three.dat"), nested.join("two.dat")]
        );
    }

    #[test]
    fn scan_without_duplicates_is_empty() {
        let dir = scratch_dir("nodupes");
        write_scratch(&dir, "x.txt", b"alpha");
        write_scratch(&dir, "y.txt", b"beta!");

        let report = scan(&[dir]);
        assert_eq!(report.files_scanned, 2);
        assert!(report.groups.is_empty());
        assert_eq!(report.removable_count(), 0);
        assert_eq!(report.reclaimable_bytes(), 0);
    }

    #[test]
    fn parse_args_reads_flags_and_paths() {
        let args = vec![
            "--delete-on-confirm".to_string(),
            "./downloads".to_string(),
            "./fotograflar".to_string(),
        ];
        let parsed = parse_args(&args).expect("valid args");
        assert_eq!(
            parsed,
            Action::Run(Options {
                paths: vec![PathBuf::from("./downloads"), PathBuf::from("./fotograflar")],
                delete_on_confirm: true,
            })
        );

        assert_eq!(parse_args(&["--help".to_string()]).unwrap(), Action::Help);
        assert_eq!(parse_args(&["-V".to_string()]).unwrap(), Action::Version);
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["--nope".to_string()]).is_err());
    }

    #[test]
    fn human_size_formats_units() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(999), "999 B");
        assert_eq!(human_size(1024), "1.0 KiB");
        assert_eq!(human_size(1024 * 1024), "1.0 MiB");
        assert_eq!(human_size(3 * 1024 * 1024 / 2), "1.5 MiB");
    }
}
