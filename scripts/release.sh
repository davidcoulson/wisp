#!/usr/bin/env bash
# Builds the version in wisp-app/Cargo.toml on a Mac over SSH, signs the disk image here and publishes it as a
# GitHub release. Run it from a clean checkout whose HEAD is the commit to release.
#
# Settings come from ~/.config/wisp-mac/release.env:
#   WISP_BUILD_HOST   user@host of the Mac that builds
#   WISP_BUILD_DIR    folder on that Mac for the source copy (default: wisp-build/src)
#   WISP_BUILD_ENV    shell text to run there first, e.g. to put cargo on the PATH (optional)
#   WISP_SIGNING_KEY  Ed25519 release key (default: ~/.config/wisp-mac/release-signing-key.pem)
#   WISP_REMOTE       git remote to push to (default: fork)
#   WISP_REPO         GitHub repository of the releases (default: davidcoulson/wisp)
# Pass --dry-run to build, sign and verify without pushing or publishing.
set -euo pipefail

cd "$(dirname "$0")/.."
config="${XDG_CONFIG_HOME:-$HOME/.config}/wisp-mac/release.env"
# shellcheck source=/dev/null
[ -f "$config" ] && . "$config"
host="${WISP_BUILD_HOST:?set WISP_BUILD_HOST in $config}"
dir="${WISP_BUILD_DIR:-wisp-build/src}"
key="${WISP_SIGNING_KEY:-$HOME/.config/wisp-mac/release-signing-key.pem}"
remote="${WISP_REMOTE:-fork}"
repo="${WISP_REPO:-davidcoulson/wisp}"
dry_run=""
[ "${1:-}" = "--dry-run" ] && dry_run=1

version="$(awk -F'"' '/^version/{print $2; exit}' wisp-app/Cargo.toml)"
dmg="target/dist/Wisp-v$version-macos-arm64.dmg"
[ -z "$(git status --porcelain)" ] || { echo "the checkout has uncommitted changes" >&2; exit 1; }
if tagged="$(git rev-parse -q --verify "refs/tags/$version^{commit}")"; then
    [ -n "$dry_run" ] || [ "$tagged" = "$(git rev-parse HEAD)" ] || { echo "tag $version is on another commit; raise the version" >&2; exit 1; }
fi
# An update signed with any other key would be refused by every installed app
public="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | base64)"
grep -qF "\"$public\"" wisp-app/src/system/update.rs || { echo "the signing key does not match the key in the app" >&2; exit 1; }

echo "== lint and test here"
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

echo "== lint, test and build $version on $host"
rsync -a --delete --exclude target --exclude .git ./ "$host:$dir/"
# The Mac has no .git, so the build number (the commit count) is passed in
# shellcheck disable=SC2029
ssh "$host" "cd '$dir' && ${WISP_BUILD_ENV:-true} && \
    nice -n 15 cargo clippy --workspace --all-targets --locked -- -D warnings && \
    nice -n 15 cargo test --workspace --locked && \
    nice -n 15 make dmg CODESIGN_IDENTITY=- BUILD_NUMBER=$(git rev-list --count HEAD)"
mkdir -p target/dist
rsync -a "$host:$dir/$dmg" "$host:$dir/$dmg.sha256" target/dist/
[ "$(cut -d' ' -f1 "$dmg.sha256")" = "$(sha256sum "$dmg" | cut -d' ' -f1)" ] || { echo "the disk image changed on the way here" >&2; exit 1; }

echo "== sign"
public_pem="$(mktemp)"
trap 'rm -f "$public_pem"' EXIT
openssl pkey -in "$key" -pubout -out "$public_pem"
openssl pkeyutl -sign -rawin -inkey "$key" -in "$dmg" -out "$dmg.sig"
openssl pkeyutl -verify -rawin -pubin -inkey "$public_pem" -in "$dmg" -sigfile "$dmg.sig"

if [ -n "$dry_run" ]; then
    echo "dry run: $dmg is built and signed, nothing pushed or published"
    exit 0
fi
echo "== publish"
[ -n "${tagged:-}" ] || git tag "$version"
git push "$remote" HEAD "$version"
gh release create "$version" "$dmg" "$dmg.sha256" "$dmg.sig" -R "$repo" --title "$version" --generate-notes --latest --verify-tag
