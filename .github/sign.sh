#!/usr/bin/env bash
# Signs a checksums.txt with devflow's release key, and verifies it with
# release.pub: what every devflow binary and installer will check.
#
#   .github/sign.sh <checksums.txt>
#   .github/sign.sh --install      only puts minisign on this runner
#
# MINISIGN_SECRET_KEY is the key file minisign -G wrote; with -W it has no
# password, else MINISIGN_PASSWORD holds it.
set -euo pipefail

if ! command -v minisign >/dev/null; then
  curl --proto '=https' --tlsv1.2 -fsSL \
    https://github.com/jedisct1/minisign/releases/download/0.12/minisign-0.12-linux.tar.gz -o "$RUNNER_TEMP/minisign.tar.gz"
  echo "9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73  $RUNNER_TEMP/minisign.tar.gz" | sha256sum -c -
  tar xzf "$RUNNER_TEMP/minisign.tar.gz" -C "$RUNNER_TEMP" --warning=no-unknown-keyword minisign-linux/x86_64/minisign
  sudo install -m 0755 "$RUNNER_TEMP/minisign-linux/x86_64/minisign" /usr/local/bin/minisign
fi
[ "$1" = --install ] && exit 0

# A release is never published unsigned: an empty secret stops it here.
if [ -z "${MINISIGN_SECRET_KEY:-}" ]; then
  echo "::error::the MINISIGN_SECRET_KEY secret is empty: the release is not published unsigned"
  exit 1
fi
umask 077
key="$RUNNER_TEMP/devflow-release.key"
trap 'rm -f "$key"' EXIT
# A key pasted without its comment line, or with carriage returns, still reads.
case "$MINISIGN_SECRET_KEY" in
  "untrusted comment:"*) printf '%s\n' "$MINISIGN_SECRET_KEY" ;;
  *) printf 'untrusted comment: devflow release key\n%s\n' "$MINISIGN_SECRET_KEY" ;;
esac | tr -d '\r' > "$key"
if [ -n "${MINISIGN_PASSWORD:-}" ]; then
  printf '%s\n' "$MINISIGN_PASSWORD" | minisign -S -s "$key" -m "$1" -t "devflow $GITHUB_REF_NAME"
else
  minisign -S -s "$key" -m "$1" -t "devflow $GITHUB_REF_NAME" < /dev/null
fi
minisign -V -p release.pub -m "$1"
