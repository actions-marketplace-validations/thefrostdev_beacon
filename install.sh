#!/usr/bin/env sh
# Beacon Firewall one-line installer for Linux.
#
#   curl -fsSL https://raw.githubusercontent.com/thefrostdev/beacon/main/install.sh | sh
#
# Downloads the latest GitHub release for this machine, checks its SHA-256
# against SHA256SUMS.txt when that file is published, and installs
# beacon-core and beacon-app into ~/.local/bin.
#
# Optional settings:
#   BEACON_INSTALL_DIR=/some/dir   install into this folder instead of ~/.local/bin
#   PREFIX=/some/prefix           install into PREFIX/bin
#   BEACON_VERSION=v0.19.0        install a specific release instead of the latest

set -eu

REPO="thefrostdev/beacon"
API="https://api.github.com/repos/${REPO}/releases"

say() { printf '%s\n' "$*"; }
fail() { printf 'Beacon installer: %s\n' "$*" >&2; exit 1; }

fetch() {
  # fetch URL OUTPUT
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$2" "$1"
  else
    fail "please install curl or wget first."
  fi
}

fetch_stdout() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 -H "Accept: application/vnd.github+json" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O - "$1"
  else
    fail "please install curl or wget first."
  fi
}

os="$(uname -s 2>/dev/null || echo unknown)"
arch="$(uname -m 2>/dev/null || echo unknown)"

case "$os" in
  Linux) ;;
  Darwin)
    say "Beacon Firewall does not ship a macOS build yet. macOS is in development."
    say ""
    say "What you can do now:"
    say "  - Follow macOS testing updates: https://github.com/${REPO}/issues/2"
    say "  - Run the Linux build inside a Linux VM or container on your Mac."
    say "  - See every release: https://github.com/${REPO}/releases/latest"
    exit 1
    ;;
  *)
    fail "unsupported system '${os}'. Beacon Firewall ships Linux and Windows builds. See https://github.com/${REPO}/releases/latest"
    ;;
esac

case "$arch" in
  x86_64|amd64) plat="linux-x86_64" ;;
  aarch64|arm64) plat="linux-aarch64" ;;
  *) fail "unsupported CPU '${arch}'. Beacon Firewall ships Linux x86_64 and Linux ARM64 (aarch64) builds." ;;
esac

if [ -n "${BEACON_INSTALL_DIR:-}" ]; then
  install_dir="$BEACON_INSTALL_DIR"
elif [ -n "${PREFIX:-}" ]; then
  install_dir="${PREFIX%/}/bin"
else
  [ -n "${HOME:-}" ] || fail "HOME is not set. Set BEACON_INSTALL_DIR to choose an install folder."
  install_dir="${HOME}/.local/bin"
fi

if [ -n "${BEACON_VERSION:-}" ]; then
  case "$BEACON_VERSION" in
    v*) tag="$BEACON_VERSION" ;;
    *) tag="v${BEACON_VERSION}" ;;
  esac
  release_url="${API}/tags/${tag}"
else
  release_url="${API}/latest"
fi

say "Finding the Beacon Firewall release for ${plat}..."
release_json="$(fetch_stdout "$release_url")" || fail "could not read the release list from GitHub."

tag="$(printf '%s' "$release_json" | tr ',' '\n' | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1)"
[ -n "$tag" ] || fail "could not find a release tag."
version="${tag#v}"

# Prefer the full archive (beacon-core and beacon-app). Fall back to a bare beacon-core binary.
asset="beacon-v${version}-${plat}.tar.gz"
if ! printf '%s' "$release_json" | grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${asset}\""; then
  bare="beacon-core-v${version}-${plat}"
  if printf '%s' "$release_json" | grep -q "\"name\"[[:space:]]*:[[:space:]]*\"${bare}\""; then
    asset="$bare"
  else
    fail "release ${tag} has no ${plat} download. See https://github.com/${REPO}/releases/tag/${tag}"
  fi
fi

base="https://github.com/${REPO}/releases/download/${tag}"
tmp="$(mktemp -d 2>/dev/null || mktemp -d -t beacon)"
trap 'rm -rf "$tmp"' EXIT INT TERM

say "Downloading ${asset} from Beacon Firewall ${tag}..."
fetch "${base}/${asset}" "${tmp}/${asset}" || fail "download failed: ${base}/${asset}"

if fetch "${base}/SHA256SUMS.txt" "${tmp}/SHA256SUMS.txt" 2>/dev/null; then
  expected="$(awk -v f="$asset" '{ name=$2; sub(/^\*/, "", name); if (name == f) { print tolower($1); exit } }' "${tmp}/SHA256SUMS.txt")"
  if [ -z "$expected" ]; then
    say "SHA256SUMS.txt has no entry for ${asset}. Skipping the checksum check."
  else
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "${tmp}/${asset}" | awk '{ print tolower($1) }')"
    elif command -v shasum >/dev/null 2>&1; then
      actual="$(shasum -a 256 "${tmp}/${asset}" | awk '{ print tolower($1) }')"
    else
      fail "need sha256sum or shasum to verify the download."
    fi
    if [ "$actual" != "$expected" ]; then
      fail "checksum mismatch for ${asset}. Expected ${expected}, got ${actual}. Nothing was installed."
    fi
    say "SHA-256 verified: ${actual}"
  fi
else
  say "This release has no SHA256SUMS.txt. Skipping the checksum check."
fi

mkdir -p "${tmp}/unpack"
case "$asset" in
  *.tar.gz)
    tar -xzf "${tmp}/${asset}" -C "${tmp}/unpack" || fail "could not unpack ${asset}."
    core_src="$(find "${tmp}/unpack" -type f -name beacon-core | head -n 1)"
    app_src="$(find "${tmp}/unpack" -type f -name beacon-app | head -n 1)"
    ;;
  *)
    core_src="${tmp}/${asset}"
    app_src=""
    ;;
esac
[ -n "${core_src:-}" ] && [ -f "$core_src" ] || fail "beacon-core was not found inside ${asset}."

mkdir -p "$install_dir" || fail "could not create ${install_dir}."
cp "$core_src" "${install_dir}/beacon-core" || fail "could not write ${install_dir}/beacon-core."
chmod 755 "${install_dir}/beacon-core"
if [ -n "${app_src:-}" ] && [ -f "$app_src" ]; then
  cp "$app_src" "${install_dir}/beacon-app" || fail "could not write ${install_dir}/beacon-app."
  chmod 755 "${install_dir}/beacon-app"
fi

say ""
say "Installed Beacon Firewall ${tag} to ${install_dir}"
"${install_dir}/beacon-core" --version || fail "the installed beacon-core did not run on this machine."

case ":${PATH:-}:" in
  *":${install_dir}:"*) on_path=yes ;;
  *) on_path=no ;;
esac

say ""
if [ "$on_path" = "yes" ]; then
  say "Next, run:"
  say "  beacon-core demo"
else
  say "${install_dir} is not on your PATH yet. Next, run:"
  say "  \"${install_dir}/beacon-core\" demo"
  say ""
  say "To use plain \"beacon-core\" later, add this line to your shell profile:"
  say "  export PATH=\"${install_dir}:\$PATH\""
fi
