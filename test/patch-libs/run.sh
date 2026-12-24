#!/bin/bash
# scripts/patch-libs.sh on a toy patches/ directory and library: what it
# takes for a patched library, and what it refuses.
#   test/patch-libs/run.sh            SCRIPT=FILE tests another copy of it
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
SCRIPT=${SCRIPT:-$here/../../scripts/patch-libs.sh}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
passes=0; fails=0
ok() {
  if eval "$1"; then passes=$((passes + 1)); echo "PASS $2"
  else fails=$((fails + 1)); echo "FAIL $2"; sed 's/^/     /' "$T/out"; fi
}
mkdir -p "$T/scripts" "$T/patches/lib"; cp "$SCRIPT" "$T/scripts/patch-libs.sh"; cd "$T"
mkdir -p v0/lib; for i in {1..30}; do echo "line $i"; done > v0/lib/a.ml; echo "one" > v0/lib/b.ml
# step N NAME SED: vN is v(N-1) changed, NAME.patch the difference
step() { cp -r "v$(($1 - 1))" "v$1"; (cd "v$1" && eval "$3"); diff -ruN "v$(($1 - 1))" "v$1" | grep -v '^diff' > "$2.patch"; }
step 1 01-one 'sed -i "s/^line 5$/line 5 fixed/" lib/a.ml'
step 2 02-two 'sed -i "s/^line 7$/line 7 fixed/" lib/a.ml'       # 01 is in its context
step 3 03-three 'echo new > lib/c.ml; rm lib/b.ml'
sed 's/line 5 fixed/line 5 fixed better/' 01-one.patch > better.patch
sed 's/^ line 8$/ line eight/; s/^ line 9$/ line nine/' 02-two.patch > fuzz.patch   # patch would take it with fuzz
stamp=.qubes-mirage-firewall-patches
as() { diff -r -x $stamp "$1" d/lib > /dev/null && [ "$(ls d)" = lib ]; }     # as v0..v3, nothing left behind
patches() { rm -f patches/lib/*; for p in "$@"; do cp "${p#*:}.patch" "patches/lib/${p%:*}.patch"; done; }
run() { sh scripts/patch-libs.sh d > out 2>&1; r=$?; }
fresh() { rm -rf d; mkdir d; cp -r "$1" d/lib; }

patches 01-one 02-two 03-three; fresh v0; run
ok '[ $r = 0 ] && as v3 && ! grep -q warning out' "a library as fetched: every patch applied"
run
ok '[ $r = 0 ] && as v3 && grep -q "already patched" out' "again: nothing to do"
sed -i 's/line 7 fixed/line 7/' d/lib/lib/a.ml; cp -r d/lib before; run
ok '[ $r != 0 ] && grep -q "lib/a.ml is not as the patches left it" out && as before' \
  "a patched file changed since: refused by its name, the library as it was"
cp v0/lib/a.ml v0/lib/b.ml d/lib/lib/; rm d/lib/lib/c.ml; run
ok '[ $r != 0 ] && grep -q "is not as the patches left it" out && as v0' "the released files put back, the stamp kept: refused"
patches 01-one 02-two; fresh v0; run; patches 01:better 02-two; run
ok '[ $r != 0 ] && grep -q "another set of patches" out && as v2' "a patch corrected: refused"
patches 01-one; run
ok '[ $r != 0 ] && grep -q "another set of patches" out && as v2' "a patch taken away: refused"
patches 01-one 02-two 03-three; run
ok '[ $r = 0 ] && as v3 && [ "$(grep -c "03-three.patch" out)" = 1 ] && ! grep -q "01-one.patch" out' "a patch added at the end: only that one applied"
# the stamp of earlier versions of the script: the hash of the set and no more
old() { cat patches/lib/*.patch | sha256sum | cut -d' ' -f1 > d/lib/$stamp; }
fresh v3; old; run
ok '[ $r = 0 ] && as v3 && grep -q "already patched" out && [ "$(wc -l < d/lib/$stamp)" -gt 1 ]' "an earlier version's stamp on a patched library: known, the stamp renewed"
fresh v0; old; run
ok '[ $r != 0 ] && grep -q "and it is not" out && as v0' "an earlier version's stamp on a library that is not patched: refused"
fresh v2; patches 01-one 02-two; old; patches 01-one 02-two 03-three; run
ok '[ $r != 0 ] && grep -q "another set of patches" out && as v2' "an earlier version's stamp for another set: refused"
fresh v3; run
ok '[ $r = 0 ] && as v3 && [ -s d/lib/$stamp ] && grep -q "warning: d/lib has no $stamp" out' \
  "a patched library with no stamp: known, and stamped, with a warning"
run
ok '[ $r = 0 ] && ! grep -q warning out' "again, now with its stamp: no warning"
fresh v3; sed -i 's/^line 20$/line 20 changed/' d/lib/lib/a.ml; run
ok '[ $r = 0 ] && grep -q "warning: d/lib has no $stamp" out' \
  "one that carries an older version of a patch, which changed more, no stamp: the warning"
fresh v1; patches 01-one 02:fuzz; run
ok '[ $r != 0 ] && as v1' "a patch that fits only with fuzz: refused, the library left as it was"
echo "SUMMARY $passes passed, $fails failed"
[ "$fails" = 0 ]
