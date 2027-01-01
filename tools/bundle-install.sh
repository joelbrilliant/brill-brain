#!/bin/sh
# brill-brain self-extracting offline installer.
# Read this header before running. Below the __BRILL_BRAIN_BUNDLE_PAYLOAD__ marker sits a
# gzipped tar holding the pure-Python brill-brain wheel and its SHA256SUMS.
#
# Security & consent guarantees:
# - Never pipes a remote script into sh.
# - Never fetches packages by name from PyPI or any package index.
# - Verifies the embedded wheel against SHA256SUMS before unpacking anything.
# - Without --yes, previews the exact setup plan strictly from a temp dir without installing anything.
# - Zero network calls required once downloaded.
#
# Usage:
#   sh install-brill-brain-<version>.sh [--yes] [--principal NAME] [--name NAME]
#                                   [--dir FOLDER] [--timezone ZONE]
#                                   [--scope personal|work|shared]
#                                   [--no-connect] [--import-sessions]
set -eu

HEADER_BYTES=@HEADER_BYTES@
MARKER="__BRILL_BRAIN_BUNDLE_PAYLOAD__"
TMP=""

say() { printf '%s\n' "$*"; }
die() { printf 'install-brill-brain: %s\n' "$1" >&2; exit "${2:-1}"; }

sha256() {
  if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else sha256sum "$1" | awk '{print $1}'; fi
}

usage() {
  say "usage: sh $0 [--yes] [--principal NAME] [--name NAME] [--dir FOLDER] [--timezone ZONE] [--scope personal|work|shared] [--no-connect] [--import-sessions]"
  say "  --yes              install tool and apply setup after user consent (without --yes, previews plan only)"
  say "  --principal NAME   your name for confirmed memories"
  say "  --name SLUG        ledger name (default <first-name>-ledger or my-ledger)"
  say "  --dir FOLDER       folder for ledgers (default ~/Brains)"
  say "  --timezone ZONE    IANA timezone name (default auto-detected)"
  say "  --scope SCOPE      vault trust boundary: personal (default), work, or shared"
  say "  --no-connect       create the brain without touching agent tool configs"
  say "  --import-sessions  opt in to indexing local past agent sessions (default off)"
}

verify_payload() {
  [ "$(head -c "$HEADER_BYTES" "$0" | tail -n 1)" = "$MARKER" ] || die "installer file is damaged or truncated; re-download and verify SHA256SUMS"
  tail -c +"$((HEADER_BYTES + 1))" "$0" > "$TMP/payload.tgz" || die "cannot read embedded payload"
  gzip -t "$TMP/payload.tgz" 2>/dev/null || die "embedded archive is corrupt; re-download and verify SHA256SUMS"
  mkdir -p "$TMP/files"
  gzip -dc "$TMP/payload.tgz" | tar -xf - -C "$TMP/files" 2>/dev/null || die "failed to unpack embedded archive"
  [ -f "$TMP/files/SHA256SUMS" ] || die "embedded archive is missing SHA256SUMS"
  WHEEL=""
  while read -r want name; do
    [ -n "$want" ] || continue
    name="${name#\*}"
    case "$name" in ""|*/*) die "invalid filename in SHA256SUMS: $name" ;; esac
    [ -f "$TMP/files/$name" ] || die "SHA256SUMS lists missing file: $name"
    got="$(sha256 "$TMP/files/$name")"
    [ "$got" = "$want" ] || die "$name failed SHA-256 verification (expected $want, got $got)"
    case "$name" in brill_brain-*.whl) WHEEL="$name" ;; esac
  done < "$TMP/files/SHA256SUMS"
  [ -n "$WHEEL" ] || die "embedded archive is missing brill_brain wheel"
}

find_python() {
  for cand in python3 python3.14 python3.13 python3.12 python3.11; do
    exe="$(command -v "$cand" 2>/dev/null || true)"
    [ -n "$exe" ] || continue
    if "$exe" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null; then
      printf '%s\n' "$exe"
      return 0
    fi
  done
  return 1
}

extract_wheel_to() {
  py_exe="$1"
  whl_path="$2"
  dest_dir="$3"
  mkdir -p "$dest_dir"
  "$py_exe" - "$whl_path" "$dest_dir" <<'PYEOF'
import sys, zipfile
from pathlib import Path

whl, dest = Path(sys.argv[1]), Path(sys.argv[2])
with zipfile.ZipFile(whl, "r") as zf:
    for info in zf.infolist():
        if info.filename.startswith(("/", "..")) or "/../" in info.filename:
            raise SystemExit(f"unsafe path in wheel: {info.filename}")
    zf.extractall(dest)
PYEOF
}

install_wheel_offline() {
  wheel_path="$TMP/files/$WHEEL"
  UV_EXE="$(command -v uv 2>/dev/null || true)"
  if [ -n "$UV_EXE" ]; then
    if "$UV_EXE" tool install --quiet --offline --no-index --reinstall "$wheel_path" >/dev/null 2>&1; then
      BIN_DIR="$("$UV_EXE" tool dir --bin)"
      INSTALLED_BIN="$BIN_DIR/brill-brain"
      if [ -x "$INSTALLED_BIN" ]; then
        return 0
      fi
    fi
  fi

  PY="$(find_python || true)"
  [ -n "$PY" ] || die "Python 3.11 or newer is required; install Python 3.11+ and re-run"

  DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}/brill-brain"
  LIB_DIR="$DATA_HOME/lib"
  BIN_DIR="$HOME/.local/bin"
  rm -rf "$LIB_DIR"
  mkdir -p "$LIB_DIR" "$BIN_DIR"
  extract_wheel_to "$PY" "$wheel_path" "$LIB_DIR"

  INSTALLED_BIN="$BIN_DIR/brill-brain"
  cat > "$INSTALLED_BIN" <<SHIM
#!$PY
import sys
sys.path.insert(0, "$LIB_DIR")
from brill_brain.cli import main
raise SystemExit(main())
SHIM
  chmod 0755 "$INSTALLED_BIN"
}

main() {
  YES=""; PRINCIPAL=""; HAVE_PRINCIPAL=""; NAME=""; DIR=""; ZONE=""; SCOPE=""; NO_CONNECT=""; IMPORT_SESSIONS=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes) YES=1; shift ;;
      --no-connect) NO_CONNECT=1; shift ;;
      --import-sessions) IMPORT_SESSIONS=1; shift ;;
      --principal) [ $# -ge 2 ] || die "--principal needs a name" 2; PRINCIPAL="$2"; HAVE_PRINCIPAL=1; shift 2 ;;
      --name) [ $# -ge 2 ] || die "--name needs a name" 2; NAME="$2"; shift 2 ;;
      --dir) [ $# -ge 2 ] || die "--dir needs a folder" 2; DIR="$2"; shift 2 ;;
      --timezone) [ $# -ge 2 ] || die "--timezone needs a zone" 2; ZONE="$2"; shift 2 ;;
      --scope) [ $# -ge 2 ] || die "--scope needs personal, work, or shared" 2; SCOPE="$2"; shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option $1 (see --help)" 2 ;;
    esac
  done

  case "$(uname -s)" in Darwin|Linux) ;; *) die "brill-brain supports macOS and Linux" ;; esac
  case "$(uname -m)" in x86_64|amd64|arm64|aarch64) ;; *) die "brill-brain supports x86_64 and arm64" ;; esac
  [ -f "$0" ] || die "cannot pipe this installer into sh; download it, verify SHA256SUMS, then run: sh install-brill-brain.sh"
  command -v shasum >/dev/null 2>&1 || command -v sha256sum >/dev/null 2>&1 || die "shasum or sha256sum is required"

  TMP="$(mktemp -d "${TMPDIR:-/tmp}/brill-brain-install.XXXXXX")" || die "cannot create temp directory"
  trap 'rm -rf "$TMP"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  verify_payload
  say "Verified embedded wheel: $WHEEL"

  # Preview mode (without --yes): execute setup plan strictly from temp dir without installing anything!
  if [ -z "$YES" ]; then
    PY="$(find_python || true)"
    [ -n "$PY" ] || die "Python 3.11 or newer is required; install Python 3.11+ and re-run"
    extract_wheel_to "$PY" "$TMP/files/$WHEEL" "$TMP/preview"
    set -- -m brill_brain.cli setup --agent --json
    [ -z "$HAVE_PRINCIPAL" ] || set -- "$@" --principal "$PRINCIPAL"
    [ -z "$NAME" ] || set -- "$@" --name "$NAME"
    [ -z "$DIR" ] || set -- "$@" --dir "$DIR"
    [ -z "$ZONE" ] || set -- "$@" --timezone "$ZONE"
    [ -z "$SCOPE" ] || set -- "$@" --scope "$SCOPE"
    [ -z "$NO_CONNECT" ] || set -- "$@" --no-connect
    [ -z "$IMPORT_SESSIONS" ] || set -- "$@" --import-sessions
    say ""
    PYTHONPATH="$TMP/preview" "$PY" "$@"
    exit $?
  fi

  install_wheel_offline
  VER="$("$INSTALLED_BIN" --version)"
  say "Installed $VER at $INSTALLED_BIN"
  BIN_PARENT="$(dirname "$INSTALLED_BIN")"
  case ":${PATH:-}:" in
    *":$BIN_PARENT:"*) ;;
    *) say "Note: $BIN_PARENT is not on your PATH. Add: export PATH=\"$BIN_PARENT:\$PATH\" (or run $INSTALLED_BIN directly)." ;;
  esac

  BRILL_BRAIN_BIN="$INSTALLED_BIN"; export BRILL_BRAIN_BIN
  PATH="$BIN_PARENT:$PATH"; export PATH

  set -- setup --agent --json --yes
  [ -z "$HAVE_PRINCIPAL" ] || set -- "$@" --principal "$PRINCIPAL"
  [ -z "$NAME" ] || set -- "$@" --name "$NAME"
  [ -z "$DIR" ] || set -- "$@" --dir "$DIR"
  [ -z "$ZONE" ] || set -- "$@" --timezone "$ZONE"
  [ -z "$SCOPE" ] || set -- "$@" --scope "$SCOPE"
  [ -z "$NO_CONNECT" ] || set -- "$@" --no-connect
  [ -z "$IMPORT_SESSIONS" ] || set -- "$@" --import-sessions

  say ""
  "$INSTALLED_BIN" "$@"
}

main "$@"
exit $?
__BRILL_BRAIN_BUNDLE_PAYLOAD__
