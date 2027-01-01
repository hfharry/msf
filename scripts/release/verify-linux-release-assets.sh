#!/bin/sh
set -eu

VERSION="${1:?version is required}"
COMMIT="${2:?commit is required}"
TAG="${3:?tag is required}"
DIST="${4:-dist}"

fail() {
  echo "linux release verification failed: $*" >&2
  exit 1
}

verify_checksum() {
  file="$1"
  checksum_file="${file}.sha256"
  [ -f "$file" ] || fail "missing asset $file"
  [ -f "$checksum_file" ] || fail "missing checksum $checksum_file"
  expected="$(awk 'NR == 1 { print $1 }' "$checksum_file")"
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{ print $1 }')"
  else
    actual="$(shasum -a 256 "$file" | awk '{ print $1 }')"
  fi
  [ "$actual" = "$expected" ] || fail "checksum mismatch for $file"
}

verify_binary() {
  binary="$1"
  expected_arch="$2"
  [ -x "$binary" ] || fail "missing executable $binary"
  python3 - "$binary" "$expected_arch" <<'PY' || fail "$binary ELF/WebUI check failed"
import struct
import sys

path, expected = sys.argv[1:]
with open(path, "rb") as handle:
    data = handle.read()
if len(data) < 20 or data[:4] != b"\x7fELF":
    raise SystemExit(f"{path} is not an ELF binary")
byte_order = "<" if data[5] == 1 else ">" if data[5] == 2 else None
if byte_order is None:
    raise SystemExit(f"{path} has an unknown ELF byte order")
machine = struct.unpack(byte_order + "H", data[18:20])[0]
machines = {"amd64": 62, "arm64": 183}
if machine != machines[expected]:
    raise SystemExit(f"{path} e_machine={machine}, want {machines[expected]} ({expected})")
if b"<!doctype html>" not in data.lower() and b"<!DOCTYPE html>" not in data:
    raise SystemExit(f"{path} does not appear to embed built web/dist/index.html")
if b"assets/" not in data:
    raise SystemExit(f"{path} does not appear to embed built web/dist/assets/")
PY
  if command -v go >/dev/null 2>&1; then
    metadata="$(go version -m "$binary" 2>&1)" || fail "cannot inspect $binary"
    if [ "$COMMIT" != "unknown" ]; then
      printf '%s\n' "$metadata" | grep -F "vcs.revision=$COMMIT" >/dev/null || fail "$binary revision is not $COMMIT"
    fi
    if [ "${VERIFY_CLEAN_VCS:-0}" = "1" ]; then
      printf '%s\n' "$metadata" | grep -F "vcs.modified=false" >/dev/null || fail "$binary was built with vcs.modified!=false"
    fi
  fi
  if [ "$(uname -s)" = "Linux" ]; then
    host_arch=""
    case "$(uname -m)" in
      x86_64|amd64) host_arch="amd64" ;;
      aarch64|arm64) host_arch="arm64" ;;
    esac
    if [ "$expected_arch" = "$host_arch" ]; then
      provenance="$("$binary" version --json 2>&1)" || fail "$binary version --json failed on native $host_arch: $provenance"
      python3 - "$provenance" "$VERSION" "$COMMIT" "$TAG" <<'PY' || fail "$binary embedded provenance mismatch"
import json
import sys

payload = json.loads(sys.argv[1])
version, commit, tag = sys.argv[2], sys.argv[3], sys.argv[4]
checks = [("version", version), ("tag", tag)]
if commit != "unknown":
    checks.append(("commit", commit))
for key, expected in checks:
    actual = payload.get(key)
    if actual != expected:
        raise SystemExit(f"{key}={actual!r}, want {expected!r}")
PY
    fi
  fi
}

verify_tarball() {
  arch="$1"
  tarball="$DIST/msf-linux-${arch}.tar.gz"
  verify_checksum "$tarball"

  extract_dir="$tmp/linux-${arch}"
  mkdir -p "$extract_dir"
  tar -xzf "$tarball" -C "$extract_dir"
  pkg_dir="$extract_dir/msf-${VERSION}-linux-${arch}"
  [ -d "$pkg_dir" ] || fail "missing package root $pkg_dir inside $tarball"

  for required in msf install.sh uninstall.sh systemd/msf.service README.md LICENSE THIRD_PARTY_NOTICES.md SHA256SUMS; do
    [ -f "$pkg_dir/$required" ] || fail "missing $required in $tarball"
  done
  [ -x "$pkg_dir/install.sh" ] || fail "install.sh is not executable in $tarball"
  [ -x "$pkg_dir/uninstall.sh" ] || fail "uninstall.sh is not executable in $tarball"
  sh -n "$pkg_dir/install.sh" || fail "install.sh syntax check failed"
  sh -n "$pkg_dir/uninstall.sh" || fail "uninstall.sh syntax check failed"

  (
    cd "$pkg_dir"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum -c SHA256SUMS >/dev/null
    else
      shasum -a 256 -c SHA256SUMS >/dev/null
    fi
  ) || fail "inner SHA256SUMS verification failed for $tarball"

  verify_binary "$pkg_dir/msf" "$arch"
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT INT TERM

verify_tarball amd64
verify_tarball arm64

echo "linux tarball/systemd release assets verified for $TAG ($COMMIT)"
