#!/usr/bin/env bash
set -euo pipefail

base=https://releases.openai.com/codex
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

download() {
  curl --proto '=https' --proto-redir '=https' --fail --silent --show-error \
    --location --retry 3 --output "$2" "$1"
}

download "$base/channels/latest" "$work/release.json"
version=$(jq -er '.tag_name | capture("^rust-v(?<v>[0-9]+[.][0-9]+[.][0-9]+)$").v' "$work/release.json")
current=$(jq -er .version sources.json)
if [[ $(printf '%s\n' "$current" "$version" | sort -V | head -1) != "$current" ]]; then
  echo "Refusing to downgrade Codex from $current to $version" >&2
  exit 1
fi

jq -e --arg version "$version" '
  def digest($arch):
    [.assets[] | select(.name == "codex-package-\($arch)-unknown-linux-musl.tar.gz") | .digest]
    | if length == 1 and (.[0] | test("^sha256:[0-9a-f]{64}$"))
      then .[0] | ltrimstr("sha256:")
      else error("Expected one SHA-256 digest for \($arch)") end;
  {version: $version, sha256: {"x86_64-linux": digest("x86_64"), "aarch64-linux": digest("aarch64")}}
' "$work/release.json" > "$work/sources.json"

if [[ $version == "$current" ]]; then
  jq -e --slurp '.[0] == .[1] or error("The pinned release has changed")' \
    sources.json "$work/sources.json" >/dev/null
  echo "Codex $version is current"
  exit 0
fi

for arch in x86_64 aarch64; do
  archive="codex-package-$arch-unknown-linux-musl.tar.gz"
  url="$base/releases/$version/$archive"
  download "$url" "$work/$archive"
  digest=$(jq -er --arg system "$arch-linux" '.sha256[$system]' "$work/sources.json")
  printf '%s  %s\n' "$digest" "$work/$archive" | sha256sum --check
  download "$url.sigstore" "$work/$archive.sigstore"
  cosign verify-blob --bundle "$work/$archive.sigstore" --new-bundle-format=false \
    --certificate-identity "https://github.com/openai/codex/.github/workflows/rust-release.yml@refs/tags/rust-v$version" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com "$work/$archive"
done

mv "$work/sources.json" sources.json
echo "Codex $current -> $version"
