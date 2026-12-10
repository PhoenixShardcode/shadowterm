# ShadowTerm

Terminal-based Linux monitoring and threat-intelligence workstation (Raspberry Pi 4B target).
Status: **Phase 0 - skeleton** (CLI, config, logging, C core build). See the project blueprint for the roadmap.

## Requirements
Debian-family Linux (Linux Mint, Kali, Raspberry Pi OS, Ubuntu), Python >= 3.10, gcc + make, git.
See `docs/platforms.md`.

## Setup
Quick path: `bash scripts/setup.sh`. Manual steps:

    python3 -m venv .venv && source .venv/bin/activate
    pip install -e ".[dev]"
    make            # builds build/libshadowterm_core.so
    make test
    shadowterm info

## Layout
- `core/` C helpers (built as a shared library, bound via ctypes)
- `shadowterm/` Python package (`cli`, `config`, `logging_setup`, `corelib`; `modules/`, `interface/`, `database/` fill in per phase)
- `config/settings.toml` default config; `tests/` pytest suite
