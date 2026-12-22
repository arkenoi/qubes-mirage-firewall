#!/bin/sh
# Run the packet-path unit tests against a configured build tree (one where
# mirage configure and the dependency fetch have run, and
# scripts/patch-libs.sh has been applied to its duniverse/). The tests are
# copied into BUILD_TREE/test-unit and built in its default (host) context;
# the unikernel itself is not rebuilt.
#   test/unit/run.sh BUILD_TREE [bench arguments for pipeline.exe]
set -eu
build=${1:?usage: test/unit/run.sh BUILD_TREE [pipeline.exe arguments]}
shift
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../.." && pwd)
[ -d "$build/duniverse" ] || { echo "run.sh: $build has no duniverse/" >&2; exit 1; }
for f in "$src"/*.ml "$src"/*.mli; do cp "$f" "$build/"; done
rm -rf "$build/test-unit"
mkdir -p "$build/test-unit"
cp -R "$here"/. "$build/test-unit/"
mv "$build/test-unit/dune.in" "$build/test-unit/dune"
rm -f "$build/test-unit/run.sh"
cd "$build"
if [ $# -eq 0 ]; then
  dune build --profile release @test-unit/runtest
else
  dune build --profile release ./test-unit/pipeline.exe
  ./_build/default/test-unit/pipeline.exe "$@"
fi
