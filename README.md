# Zambia Antivirus

Real-time protection for **Windows** and **Linux**. `zav` stays running, scans a file when it is created or changed, and moves a match into quarantine.

On Linux as root it also **blocks the open** (`fanotify`), so another program cannot read the file. On Windows, and on Linux without root, it quarantines as soon as the write finishes. Stopping a Windows program *before* it starts still needs a signed filesystem minifilter; this version does not install a kernel driver.

The built-in signature is the harmless [EICAR test file](https://www.eicar.org/download-anti-malware-testfile/). Add your own indicators in a JSON file. This is not a cloud antivirus and it does not phone home.

## Build

Install Rust from [rustup.rs](https://rustup.rs), then:

```bash
cargo build --release
```

The binary is `target/release/zav` (Windows: `target\release\zav.exe`).

Windows needs the MSVC build tools (the rustup installer can set those up).

## Try it on one folder first

```bash
mkdir -p /tmp/zav-demo
./target/release/zav watch --path /tmp/zav-demo --no-block
```

In another terminal, download the EICAR test file into `/tmp/zav-demo`, or copy the official 68-byte string from eicar.org. Within a second the file should disappear from that folder.

```bash
./target/release/zav quarantine list
./target/release/zav quarantine restore <id>
./target/release/zav scan --report /tmp/zav-demo
```

`--report` only prints matches. Without it, `scan` quarantines them.

## Real-time protection

```bash
# Linux, your user. Quarantines on write. Starts at login.
./target/release/zav install

# Linux, whole machine. Blocks opens. Needs root.
sudo ./target/release/zav install --system

# Watch specific directories (repeat --path).
./target/release/zav watch --path "$HOME/Downloads" --path "$HOME/Desktop"
```

Windows, from the built folder:

```powershell
.\target\release\zav.exe watch --path "$env:USERPROFILE\Downloads"
.\target\release\zav.exe install
```

`install` registers a Scheduled Task named `ZambiaAntivirus` at logon. An elevated PowerShell window can use `zav install --system` (highest privileges). `packaging/install-task.ps1` does the same thing.

Default watch directories are Downloads, Desktop, Documents, and the temp directory. `zav paths` prints them. The tool refuses to watch `/` or a drive root unless you pass `--allow-root`.

## Quarantine and logs

`zav paths` prints the real watch folders, quarantine folder, and signatures file for this machine.

`detections.log` in that folder is one line per quarantine. Override the directory with `ZAV_DATA`.

`zav quarantine list`, `zav quarantine restore <id>`, and `zav quarantine delete <id>`.

## Your own signatures

Create the file printed concept below (the real path is the config directory, or set `ZAV_SIGNATURES`):

- Linux: `~/.config/zav/signatures.json`
- Windows: `%APPDATA%\zav\config\signatures.json`

```json
{
  "sha256": [
    {
      "id": "sample-hash",
      "name": "Example hash",
      "hash": "0000000000000000000000000000000000000000000000000000000000000000"
    }
  ],
  "contains_hex": [
    {
      "id": "sample-bytes",
      "name": "Example bytes",
      "hex": "5a414d4249412d414e54495649525553"
    }
  ]
}
```

Custom byte patterns must be at least 16 bytes (32 hex characters). Short patterns are rejected so a tiny string cannot quarantine normal files. Hashes are SHA-256 of the whole file, and only files up to 8 MB get a full-file hash. Larger files are checked for byte patterns in the first 8 MB.

## What this does not do

- It does not scan memory, email, or encrypted archives.
- It does not replace Microsoft Defender or ClamAV. You can run it beside them; do not point it at the other product's quarantine.
- Linux open-blocking watches the directories you name, including new subfolders it can mark, and stops at 20,000 directories.
- A userspace watcher can lose events if the kernel queue overflows. The log says so when that happens.

## Tests

```bash
cargo test
```

GitHub Actions builds and tests on Ubuntu and Windows.
