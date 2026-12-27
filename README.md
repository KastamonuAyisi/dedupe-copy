# dedupe-copy
[![Sponsor](https://img.shields.io/badge/Sponsor-KastamonuAyisi-ff69b4?logo=github&style=flat-square)](https://github.com/sponsors/KastamonuAyisi) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Find duplicate files in a folder by SHA-256 content hash.**

`dedupe-copy` walks one or more directories (or single files), hashes their contents with
SHA-256, groups byte-for-byte identical files together, and prints a report telling you
which copies are **removable**. It **never deletes, moves or modifies anything** — it only
reports, so you stay in control.

## What it does

- Recursively scans the given folders (symlinked directories are not followed).
- Buckets files by size first, so only files that *could* be duplicates are actually hashed.
- Streams each candidate through SHA-256 in 64 KiB chunks (constant memory, handles big files).
- Groups files by `(size, SHA-256)`, so matches are exact — same content, byte for byte.
- Within every group, keeps the **shallowest** path (fewest path components, then
  lexicographic order) and marks the rest as **REMOVABLE** candidates.
- Prints groups, sizes, hashes, a summary (groups, removable copies, reclaimable space) and a
  reminder that removal is manual.
- Optional `--delete-on-confirm` shows an interactive `yes` prompt and prints a **removal
  plan (dry run)**. It still does not delete anything — you apply the removal yourself.

## Safety guarantees

- **No network access**: no HTTP client, no sockets, no URLs.
- **No file deletion**: there is no unlink / remove / rename / write call anywhere in the code.
- **No external commands**: `std::process::Command` is never used.
- **Only the Rust standard library**: zero dependencies (`[dependencies]` is empty), so
  `cargo build` works offline once the toolchain is installed.
- **No secrets**: no tokens, API keys or credentials are stored or read.

## Install

### From source with `cargo install`

```sh
git clone https://github.com/<your-user>/dedupe-copy.git
cd dedupe-copy
cargo install --path .
```

This puts the `dedupe-copy` binary in `~/.cargo/bin`.

### Or just build it

```sh
git clone https://github.com/<your-user>/dedupe-copy.git
cd dedupe-copy
cargo build --release
./target/release/dedupe-copy --help
```

Requirements: a stable Rust toolchain (edition 2021). No system libraries needed.

## Usage

```sh
dedupe-copy [OPTIONS] <DIR|FILE>...
```

| Option | Meaning |
| --- | --- |
| `--delete-on-confirm` | Prompt once for confirmation and print a removal plan (dry run — nothing is deleted). |
| `-h`, `--help` | Show help and exit. |
| `-V`, `--version` | Show version and exit. |

You can pass as many paths as you like; they are scanned together, so duplicates are found
across directories too.

### Examples

Find duplicates in a downloads folder:

```sh
dedupe-copy ./downloads
```

```text
dedupe-copy — duplicate report (SHA-256)
Scanned 3 file(s), hashed 2 candidate(s).

Group 1 — 11 B — sha256:b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9
  KEEP       ./downloads/a/one.txt
  REMOVABLE  ./downloads/b/copy.txt

Summary: 1 duplicate group(s), 1 removable copy(ies), 11 B reclaimable.
Reminder: dedupe-copy never deletes files. Review the list, then remove copies yourself.
```

Ask for a confirmation prompt and a removal plan (still a dry run):

```sh
dedupe-copy --delete-on-confirm ./fotograflar
```

```text
1 file(s) are marked as removable. This is a dry run: no file will be deleted.
Type 'yes' to print the removal plan, anything else to abort: yes

Removal plan (dry run — nothing was deleted):
  keep      ./fotograflar/original.jpg
  would drop ./fotograflar/backup/original.jpg  (2.4 MB)

Confirmed: 1 path(s) listed, 2.4 MB total. Apply the removal yourself when ready.
```

Scan several folders together and feed the output to a file for review:

```sh
dedupe-copy ./photos ./archive ./usb-backup | tee duplicates.txt
```

## Exit status

- `0` — scan completed (whether or not duplicates were found).
- `1` — invalid arguments, unreadable path, or an I/O error while reading a file.

An incomplete scan exits with `1` and prints no removal recommendations or confirmation prompt, even when other paths were read successfully.

## Development

```sh
cargo test            # unit tests (SHA-256 vectors, grouping, CLI parsing, keep/removable rules)
cargo build --release # optimized binary in target/release/dedupe-copy
```

## License

MIT — see [LICENSE](LICENSE). This tool is **free** to use, modify and redistribute, for
personal and commercial work alike. There is no paid tier and no telemetry.

If it saved you some disk space and you feel like it, you can support development
voluntarily via **GitHub Sponsors** (<https://github.com/sponsors>). Donations are entirely
optional; the software stays MIT-licensed and free either way.