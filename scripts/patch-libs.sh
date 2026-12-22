#!/bin/sh
# Apply the library patches under patches/<library>/ to a build tree's
# duniverse/<library>, in name order, for every library patches/ has a
# directory for. Run it after the dependencies are fetched and before the
# build:
#   scripts/patch-libs.sh BUILD_TREE/duniverse
# Idempotent: a library patched with this set of patches is left alone
# (.qubes-mirage-firewall-patches in it holds the set's sha256). A library
# that carries another set is refused, never built half patched: start
# again from a pristine tree (fetch the dependencies again, or reverse the
# old set with patch -R -p1, last patch first, and delete the stamp). Each
# set is tried on a copy first, so a set that does not apply leaves the
# tree as it was. A patch must apply exactly, with no fuzz (GNU patch
# otherwise ignores up to two context lines at each end of a hunk, so a
# changed upstream file could be patched and stamped as pristine), and
# leaves no .orig behind.
#
# patches/shared-memory-ring/01-indices-modulo-2-32.patch is
# qubes-mirage-tor's patches/shared-memory-ring-3.2.1.patch, unchanged.
set -eu
duniverse=${1:?usage: scripts/patch-libs.sh BUILD_TREE/duniverse}
top=$(cd "$(dirname "$0")/.." && pwd)
for set in "$top"/patches/*/; do
  lib=$(basename "$set")
  dir=$duniverse/$lib
  [ -d "$dir" ] || { echo "patch-libs: $dir does not exist" >&2; exit 1; }
  want=$(cat "$set"/*.patch | sha256sum | cut -d' ' -f1)
  stamp=$dir/.qubes-mirage-firewall-patches
  if [ -e "$stamp" ]; then
    if [ "$(cat "$stamp")" = "$want" ]; then
      echo "patch-libs: $lib already patched"
      continue
    fi
    echo "patch-libs: $dir carries another set of patches; start again from a pristine $lib" >&2
    exit 1
  fi
  trial=$dir.patch-trial
  rm -rf "$trial"
  cp -R "$dir" "$trial"
  for p in "$set"/*.patch; do
    if ! patch -d "$trial" -p1 -N -s -f --fuzz=0 --no-backup-if-mismatch < "$p" >/dev/null; then
      rm -rf "$trial"
      echo "patch-libs: $(basename "$p") does not apply to $dir (not pristine, or another version of $lib)" >&2
      exit 1
    fi
  done
  rm -rf "$trial"
  for p in "$set"/*.patch; do patch -d "$dir" -p1 -N -s -f --fuzz=0 --no-backup-if-mismatch < "$p"; done
  echo "$want" > "$stamp"
  echo "patch-libs: patched $lib ($(ls "$set" | wc -l) patches)"
done
