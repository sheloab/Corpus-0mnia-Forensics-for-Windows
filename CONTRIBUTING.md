# Contributing to Corpus-0mnia Forensics (C0F) for Windows

Bug reports, new artifact suggestions, and code contributions are welcome.

## Reporting Issues & Sharing Ideas

1. Open an issue in this repository using the **Problem with C0F (Windows)** template (or open a standard issue for feature ideas).
2. Always include your **C0F version** (`c0f.exe --version`), **Windows edition**, **build number**, and **architecture** (32-bit or 64-bit).
3. **Never attach forensic evidence:** Do **not** upload `.7z` collection archives, RAM images, registry hives, or `C0F Windows ....html` reports—they contain SAM/cached password hashes, browser credentials/cookies, cryptographic keys, and personal user data. Attach **only** `C0F_<run ID>.support.log`, and read it first: it names the security products on the host.
4. **Security problems:** do not open an issue. Follow [`SECURITY.md`](SECURITY.md).

## Submitting Code Changes

If you submit a pull request, please follow these forensic integrity rules:

* **Strictly Read-Only on the Target:** C0F must never modify files, registry settings, or services on the examined machine. All collected data must go exclusively to the designated destination folder. Known exceptions: the signed WinPmem driver is loaded for the RAM image and removed afterwards, and reading a file can change its access time. Keep any other trace as small as possible and describe it in your pull request.
* **Minimize Host Dependencies:** Rely on C0F's bundled standalone tools and direct raw NTFS/API reads rather than spawning unverified host binaries.
* **Clean Compilation:** Ensure C code builds with `build.sh` (`-Wall -Wextra -Werror`) and that new structures match the official Windows SDK (`tests/layout-check.c`).
* **Test in a Virtual Machine:** Validate every change on an isolated Windows virtual machine (testing both live collection and `--image` offline mode where applicable) and explicitly state which Windows version(s) and build(s) you tested on in your pull request description.
