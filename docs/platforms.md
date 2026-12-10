# Supported platforms

ShadowTerm targets the **Debian family** (apt, glibc, Python 3.10+), so one code base and one setup path serve:

| Platform | Arch | Python | Notes |
|---|---|---|---|
| Linux Mint 21.x | x86_64 | 3.10 | Uses the `tomli` backport (installed automatically). |
| Linux Mint 22.x | x86_64 | 3.12 | Mint has no official ARM build, so it cannot run on the Pi. |
| Kali Linux (rolling) | x86_64 / ARM64 | 3.12+ | Kali also has a Pi 4 image. Run as a normal user, not root. |
| Raspberry Pi OS (Bookworm) | ARM64 | 3.11 | The portable cyberdeck target. |

Rules that keep this working everywhere:
- Install into a venv (Mint 22 and Kali block system-wide `pip install`).
- C code is portable C11/GNU (`gcc`, glibc, `/proc`); no x86-only code.
- Python code stays 3.10-compatible (avoid 3.11+ only features unless guarded).
- Features needing privileges (later: packet capture) use Linux capabilities or an explicit prompt, never "run as root".

Other distros (Arch/EndeavourOS, etc.) should work after installing the same tools by hand; they are not CI targets.
