#!/usr/bin/env bash
# Install the `osint` CLI so you can run it from anywhere.
#
#   git clone https://github.com/<you>/<repo>
#   cd <repo>
#   ./install.sh
#
# The core has ZERO third-party dependencies, so this is fast and robust:
#   * if pipx is available, it installs a proper isolated package;
#   * otherwise it drops a tiny launcher on your PATH that runs this repo
#     directly (works even on Homebrew "externally-managed" Pythons).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXTRAS="${1:-}"                       # e.g. ./install.sh all -> optional extras
SPEC="$REPO"; [ -n "$EXTRAS" ] && SPEC="${REPO}[${EXTRAS}]"

cyan() { printf '\033[36m%s\033[0m\n' "$*"; }
warn() { printf '\033[33m%s\033[0m\n' "$*"; }

command -v python3 >/dev/null 2>&1 || {
  warn "Python 3.10+ is required ('python3' not found). Try: brew install python"
  exit 1
}

# ---- Path A: pipx (preferred, isolated, real package) ---------------------- #
if command -v pipx >/dev/null 2>&1; then
  cyan "Installing with pipx from ${REPO} ..."
  pipx install --force "$SPEC"
  echo
  cyan "Done! $(osint version 2>/dev/null || echo 'osint installed')"
  echo "Try:  osint help"
  exit 0
fi

# ---- Path B: zero-dependency launcher on PATH ------------------------------ #
warn "pipx not found — installing a lightweight launcher instead."
warn "(For a fully isolated install:  brew install pipx && pipx ensurepath, then re-run.)"

BIN="${HOME}/.local/bin"
mkdir -p "$BIN"
LAUNCHER="${BIN}/osint"
cat > "$LAUNCHER" <<EOF
#!/usr/bin/env bash
# Auto-generated launcher for osint-platform (pure-stdlib, no install needed).
exec env PYTHONPATH="${REPO}/src" python3 -m osint "\$@"
EOF
chmod +x "$LAUNCHER"
cyan "Installed launcher at ${LAUNCHER}"

echo
if command -v osint >/dev/null 2>&1; then
  cyan "Done! $(osint version)"
  echo "Try:  osint help"
else
  warn "Almost there — '${BIN}' is not on your PATH yet."
  echo  "Add it (zsh):"
  echo  "  echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc && exec zsh"
  echo  "Then run:  osint help"
fi
