#!/usr/bin/env bash
# ShadowTerm setup: installs build tools (apt-based distros), creates .venv, installs the
# package, builds the C core and runs the tests. Run from the repository root.
set -euo pipefail

cd "$(dirname "$0")/.."

os_id="unknown"; os_like=""
if [ -r /etc/os-release ]; then
    # shellcheck disable=SC1091
    . /etc/os-release
    os_id="${ID:-unknown}"; os_like="${ID_LIKE:-}"
fi
echo "Detected: ${PRETTY_NAME:-$os_id}"

if command -v apt-get >/dev/null 2>&1; then
    # Debian family: Linux Mint, Kali, Raspberry Pi OS, Ubuntu
    if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo"; fi
    $SUDO apt-get update
    $SUDO apt-get install -y build-essential python3 python3-venv python3-pip git
else
    echo "No apt-get found ($os_id $os_like). Install gcc, make, python3 (>=3.10), venv support and git yourself" >&2
    echo "(e.g. on Arch/EndeavourOS: sudo pacman -S base-devel python git), then re-run." >&2
fi

if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)'; then
    echo "Python >= 3.10 is required (found: $(python3 --version 2>&1))." >&2
    exit 1
fi

python3 -m venv .venv
# shellcheck disable=SC1091
. .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
make
make test

echo
echo "Done. Activate with: source .venv/bin/activate   then run: shadowterm info"
