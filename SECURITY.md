# Security Policy — Corpus-0mnia Forensics (C0F) for Windows

## Supported Versions

Only the latest release of **C0F for Windows** receives security updates and bug fixes. Please ensure you are running the newest version before deploying the kit or reporting an issue.

| Version | Supported |
| :--- | :--- |
| Latest (`0.4.3`) | Yes |
| `< 0.4.3` | No |

---

## Reporting a Vulnerability

If you discover a security vulnerability in **C0F for Windows** (`c0f.exe`, `C0F.cmd`, `c0f-ntfs`), its bundled utilities, or its signature-verification workflow:

1. Navigate to the **Security** tab of this GitHub repository.
2. Click **Report a vulnerability** to open a private security advisory.

**Please do not disclose security vulnerabilities through public GitHub issues, pull requests, or discussions.**

---

## Strict Rule: Never Share Forensic Evidence

When reporting bugs, crashes, or vulnerabilities, **never attach or upload collected evidence**:

* **Do not send** `.7z` collection archives, raw RAM images, registry hives, or generated `C0F Windows ....html` reports. These artifacts contain sensitive host data, including SAM/cached password hashes, readable browser credentials/cookies, cryptographic keys, and personal user files.
* **What to send instead:** To help diagnose an execution error, attach **only** `C0F_<run ID>.support.log`. This diagnostic log is sanitized and contains no hostnames, IP addresses, usernames, or credentials. It does name the security products found on the host and their versions, so read it before you post it in public.

---

## Verifying Release Integrity

Before staging **C0F for Windows** on a forensic workstation or target host, always verify the cryptographic signature of the release package:

* Every official release is signed. The public key is `c0f-minisign.pub`, attached to every release and printed in the README.
* Follow the Quick Start of the release notes (`minisign` and `certutil`) before extracting or running `C0F-KIT`. More checks: [`docs/VERIFY.md`](docs/VERIFY.md).
