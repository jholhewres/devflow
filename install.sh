#!/bin/sh
# Installs devflow and registers it with the agent CLIs and IDEs found here.
#
#     curl -fsSL https://raw.githubusercontent.com/jholhewres/devflow/main/install.sh | sh
#
# What it does, in order, and nothing else:
#
#   1. asks GitHub which release is the latest, or takes --version;
#   2. downloads the archive that fits this machine, and checksums.txt;
#   3. with minisign installed, refuses to go on unless checksums.txt is
#      signed by devflow's release key, but for a release pinned before
#      0.8.0, released unsigned; without it, says it was not checked;
#   4. refuses to go on unless the archive matches its checksum;
#   5. puts `devflow` in ~/.local/bin (or --bin-dir);
#   6. runs `devflow register`, which adds devflow to each tool found:
#      Claude Code (its plugin marketplace), Codex and Gemini CLI (their own
#      commands), Cursor, OpenCode and VS Code (their JSON config, copied to
#      <file>.devflow-backup first). Run again, it changes only what differs.
#
# Options:
#
#   --tools=claude,codex   only these: claude, codex, gemini, cursor,
#                          opencode, vscode (default: every one found)
#   --version=0.1.0        that release instead of the latest
#   --bin-dir=DIR          install there instead of ~/.local/bin
#   --from=FILE            install a local archive or binary, no download
#   --no-register          install the binary only
#   --dry-run              download and verify, then say what would change
#   --uninstall            take devflow out of the tools, then the binary
#
# Everything is inside `main`, called on the last line: a download cut off
# half way through defines a function and runs nothing.

set -eu

REPO="jholhewres/devflow"
# devflow's release key, minisign's: release.pub in the repository, which a
# test keeps equal to this copy.
RELEASE_KEY="RWQTOZOiXgGYDBHQBCICVyR3H11ac+vgPI4/NBDBaU4J6VG5DKz8RwT5"

say() { printf 'devflow: %s\n' "$*"; }
fail() {
  printf 'devflow: %s\n' "$*" >&2
  exit 1
}

fetch() {
  # HTTPS only, never older than TLS 1.2.
  curl --proto '=https' --tlsv1.2 -fsSL "$@"
}

latest_version() {
  # The `latest` page redirects to the tag: no API, no rate limit.
  where=$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' \
    "https://github.com/$REPO/releases/latest") || return 1
  tag=${where##*/}
  case "$tag" in
    v[0-9]*) printf '%s\n' "${tag#v}" ;;
    *) return 1 ;;
  esac
}

# The newest release with an archive for $1: macOS joins a release after the
# others, and until then the one before is what a Mac installs.
newest_for() {
  fetch "https://api.github.com/repos/$REPO/releases?per_page=20" |
    grep -o "/releases/download/v[0-9][0-9.]*/devflow_[0-9.]*_$1\.tar\.gz" |
    head -n 1 | sed 's|.*/download/v||; s|/.*||'
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print $1 }'
  else
    fail "neither sha256sum nor shasum is installed, so the download cannot be checked"
  fi
}

# Whether release $1 came before 0.8.0, the first one signed. A version
# that is not numbers is not.
before_signing() {
  major=${1%%.*}
  rest=${1#*.}
  minor=${rest%%.*}
  case "$major.$minor" in
    *[!0-9.]* | .* | *.) return 1 ;;
  esac
  [ "$major" = 0 ] && [ "$minor" -lt 8 ]
}

# Refuses unless $1/checksums.txt is signed by RELEASE_KEY, its signature
# fetched from the release at $2, when minisign is here to tell.
verify_signature() {
  if ! command -v minisign >/dev/null 2>&1; then
    say "signature not checked: minisign is not installed (install it and run this again to check it)"
    return
  fi
  # Only a version asked for: one learned as the latest is never let down
  # to an unsigned release.
  if [ -n "$pinned" ] && before_signing "$version"; then
    say "v$version was released unsigned, before 0.8.0: going on by its checksum alone"
    return
  fi
  fetch "$2/checksums.txt.minisig" -o "$1/checksums.txt.minisig" ||
    fail "release v$version has no checksums.txt.minisig: refusing to install it unsigned (one before 0.8.0 goes on by its checksum when pinned with --version)"
  minisign -V -q -m "$1/checksums.txt" -P "$RELEASE_KEY" >/dev/null ||
    fail "checksums.txt is not signed by devflow's release key: refusing to install it"
  say "signature verified"
}

platform() {
  case "$(uname -s)" in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    MINGW* | MSYS* | CYGWIN*) fail "on Windows, install it from PowerShell: irm https://raw.githubusercontent.com/$REPO/main/install.ps1 | iex" ;;
    *) fail "no build for $(uname -s): install from source with cargo install --git https://github.com/$REPO devflow-mcp" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail "no build for $(uname -m)" ;;
  esac
  printf '%s_%s\n' "$os" "$arch"
}

# Puts the verified binary at $1/devflow: from --from, or downloaded.
obtain() {
  into=$1
  if [ -n "$from" ]; then
    [ -f "$from" ] || fail "$from is not a file"
    case "$from" in
      *.tar.gz) tar xzf "$from" -C "$into" devflow || fail "$from holds no devflow" ;;
      *) cp "$from" "$into/devflow" ;;
    esac
    say "using $from"
    return
  fi
  if [ -z "$version" ]; then
    version=$(latest_version) || fail "could not tell the latest release; pass --version"
  fi
  machine=$(platform) || exit 1
  archive="devflow_${version}_$machine.tar.gz"
  base="https://github.com/$REPO/releases/download/v$version"
  say "downloading $archive"
  if [ -z "$pinned" ] && ! fetch "$base/$archive" -o "$into/$archive"; then
    before=$(newest_for "$machine")
    [ -n "$before" ] || fail "no $archive in release v$version"
    say "v$version has no build for $machine yet: taking v$before"
    version=$before
    archive="devflow_${version}_$machine.tar.gz"
    base="https://github.com/$REPO/releases/download/v$version"
  fi
  [ -f "$into/$archive" ] || fetch "$base/$archive" -o "$into/$archive" || fail "no $archive in release v$version"
  fetch "$base/checksums.txt" -o "$into/checksums.txt" || fail "release v$version has no checksums.txt"
  verify_signature "$into" "$base"
  want=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$into/checksums.txt")
  [ -n "$want" ] || fail "checksums.txt does not list $archive"
  got=$(sha256_of "$into/$archive")
  [ "$want" = "$got" ] || fail "$archive does not match its checksum: refusing to install it"
  say "checksum verified"
  tar xzf "$into/$archive" -C "$into" devflow || fail "$archive holds no devflow"
}

main() {
  tools=""
  version="${DEVFLOW_VERSION:-}"
  bin_dir="${DEVFLOW_BIN_DIR:-$HOME/.local/bin}"
  from=""
  register=1
  dry=0
  uninstall=0
  for arg in "$@"; do
    case "$arg" in
      --tools=*) tools=${arg#--tools=} ;;
      --version=*) version=${arg#--version=} ; version=${version#v} ;;
      --bin-dir=*) bin_dir=${arg#--bin-dir=} ;;
      --from=*) from=${arg#--from=} ;;
      --no-register) register=0 ;;
      --dry-run) dry=1 ;;
      --uninstall) uninstall=1 ;;
      -h | --help)
        sed -n '2,30p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'
        return 0
        ;;
      *) fail "unknown option $arg (see --help)" ;;
    esac
  done
  pinned=${version:+1}

  set --
  [ -n "$tools" ] && set -- "--tools=$tools"
  [ "$dry" = 1 ] && set -- "$@" --dry-run

  if [ "$uninstall" = 1 ]; then
    installed="$bin_dir/devflow"
    [ -x "$installed" ] || installed=$(command -v devflow 2>/dev/null || true)
    [ -n "$installed" ] || fail "devflow is not installed"
    "$installed" unregister "$@" </dev/null || say "some tools kept devflow; see above"
    if [ "$dry" = 1 ]; then
      say "would remove $installed"
    else
      rm -f "$installed"
      say "removed $installed"
    fi
    return 0
  fi

  command -v curl >/dev/null 2>&1 || [ -n "$from" ] || fail "curl is needed"
  work=$(mktemp -d "${TMPDIR:-/tmp}/devflow.XXXXXX")
  trap 'rm -rf "$work"' EXIT INT TERM
  obtain "$work"
  chmod 0755 "$work/devflow"
  "$work/devflow" --version >/dev/null 2>&1 || fail "the binary does not run on this machine"

  target="$bin_dir/devflow"
  if [ "$dry" = 1 ]; then
    say "would install $("$work/devflow" --version) to $target"
    run="$work/devflow"
  else
    mkdir -p "$bin_dir"
    # Into place by rename, so a running devflow is never half overwritten.
    cp "$work/devflow" "$target.new"
    mv -f "$target.new" "$target"
    say "installed $("$target" --version) to $target"
    run="$target"
  fi

  if [ "$register" = 1 ]; then
    "$run" register --bin="$target" "$@" </dev/null || say "some tools were not registered; see above"
  fi

  case ":$PATH:" in
    *":$bin_dir:"*) ;;
    *) say "$bin_dir is not on PATH: add it to your shell's profile so agent CLIs find devflow" ;;
  esac

  if [ "$dry" = 0 ]; then
    say 'next: run `devflow setup` in your project, which sets it up and switches devflow on with your yes'
  fi
}

main "$@"
