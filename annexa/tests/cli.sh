#!/bin/sh
# CLI checks: exit codes of annexa-node (0 nothing fired, 2 fired, 1 error, 2 usage).
B=build/$(uname -s)-$(uname -m)/annexa-node
T=build/tmp/cli
mkdir -p $T
fail=0
check() {   # expected-code description command...
    want=$1; what=$2; shift 2
    "$@" > $T/out.txt 2>&1; got=$?
    if [ "$got" -ne "$want" ]; then echo "cli: $what: exit $got, expected $want"; cat $T/out.txt; fail=1; fi
}
check 2 "unknown subcommand" $B bogus
printf "P(gap) = B('storeFrag', [OFF > 0, 1]),\nS(only_store) = B('storeFrag')*,\n" > $T/rules.pat
printf "B(a) = storeFrag(OFF=0).storeFrag(OFF=10).0,\nB(b) = storeFrag(OFF=0).0,\n" > $T/fires.ba
printf "B(b) = storeFrag(OFF=0).0,\n" > $T/clean.ba
printf "B(c) = storeFrag(OFF=0).receiveFrag().0,\n" > $T/nonconf.ba
check 2 "pattern fires" $B match --sem constraints/bp/bp.sem --rules $T/rules.pat --trace $T/fires.ba
grep -q "a gap fired 1..1" $T/out.txt || { echo "cli: missing 'a gap fired 1..1'"; cat $T/out.txt; fail=1; }
check 0 "nothing fires" $B match --sem constraints/bp/bp.sem --rules $T/rules.pat --trace $T/clean.ba
check 2 "spec broken" $B match --sem constraints/bp/bp.sem --rules $T/rules.pat --trace $T/nonconf.ba
grep -q "c only_store nonconformant at 1" $T/out.txt || { echo "cli: missing nonconformant line"; cat $T/out.txt; fail=1; }
check 1 "missing file" $B match --sem constraints/bp/bp.sem --rules $T/nope.pat --trace $T/clean.ba
printf "P(x) = B('nope'),\n" > $T/bad.pat
check 1 "bad rule file" $B match --sem constraints/bp/bp.sem --rules $T/bad.pat --trace $T/clean.ba
grep -q "unknown action nope" $T/out.txt || { echo "cli: bad rule file gave no reason"; fail=1; }
check 1 "budget exhausted" $B match --sem constraints/bp/bp.sem --rules $T/rules.pat --trace $T/fires.ba --budget 2
# annexa-node s1: a Sentinel-1 packet file through the stream gate (files: build/tmp/s1)
S1=build/tmp/s1
S1CFG=$T/s1.json
printf '{"policy": {"expect_dtid": 11079168, "expect_ecc": 7, "expect_rxch": 1}}' > $S1CFG
check 0 "s1 good file delivered" $B s1 --package constraints/s1/gate-s1-v1.json --config $S1CFG --isp $S1/good.dat --annot $S1/annot.dat --out-dir $T/s1good
grep -q "700 packets.* deliver" $T/out.txt || { echo "cli: s1 good: no summary line"; cat $T/out.txt; fail=1; }
check 0 "s1 measure delivers a flagged file" $B s1 --package constraints/s1/gate-s1-v1.json --config $S1CFG --isp $S1/duplicate.dat --annot $S1/annot.dat --out-dir $T/s1dup
grep -q "duplicate_packet" $T/out.txt || { echo "cli: s1 duplicate: rule not printed"; cat $T/out.txt; fail=1; }
check 3 "s1 enforce keeps a flagged file back" $B s1 --package build/tmp/s1pkg_enforce/gate-s1-v1.json --config $S1CFG --isp $S1/duplicate.dat --annot $S1/annot.dat --name s1d-ew-raw-s-hh-20261118t152946-20261118t153041-005523-00a90e.dat --out-dir $T/s1enf
check 1 "s1 missing file" $B s1 --package constraints/s1/gate-s1-v1.json --isp $S1/nope.dat --out-dir $T/s1x
check 1 "s1 bundle package refused" $B s1 --package constraints/bp/gate-v4.json --isp $S1/good.dat --out-dir $T/s1y
grep -q "not for Sentinel-1 packets" $T/out.txt || { echo "cli: s1 with a bundle package gave no reason"; cat $T/out.txt; fail=1; }
check 0 "s1 inspect" $B s1 --inspect 5 --isp $S1/good.dat --annot $S1/annot.dat
grep -q '"spct":4' $T/out.txt || { echo "cli: s1 inspect printed no packet 4"; cat $T/out.txt; fail=1; }
# annexa-node cfdp: a capture of CFDP PDUs through the CFDP gate (files: build/tmp/cfdp)
CF=build/tmp/cfdp
check 0 "cfdp good transfer delivered" $B cfdp --package constraints/cfdp/gate-cfdp-v2.json --config config/gate-cfdp.json --pdus $CF/good.cfdp --content-package constraints/s1/gate-s1-v1.json --out-dir $T/cfgood
grep -q "1 delivered, 0 kept back" $T/out.txt || { echo "cli: cfdp good: no summary line"; cat $T/out.txt; fail=1; }
cmp -s $T/cfgood/inbox/excerpt-vv.dat $CF/cargo.dat || { echo "cli: cfdp good: the delivered file is not the cargo"; fail=1; }
check 0 "cfdp measure delivers a flagged file" $B cfdp --package constraints/cfdp/gate-cfdp-v2.json --pdus $CF/forged_first.cfdp --out-dir $T/cfforged
grep -q "repeated_data_differs" $T/out.txt || { echo "cli: cfdp forged: rule not printed"; cat $T/out.txt; fail=1; }
check 3 "cfdp enforce keeps a flagged file back" $B cfdp --package build/tmp/cfdppkg_enforce/gate-cfdp-v2.json --pdus $CF/forged_first.cfdp --out-dir $T/cfenf
[ ! -e $T/cfenf/inbox/excerpt-vv.dat ] || { echo "cli: cfdp enforce: the forged file is in the inbox"; fail=1; }
check 1 "cfdp missing capture" $B cfdp --package constraints/cfdp/gate-cfdp-v2.json --pdus $CF/nope.cfdp --out-dir $T/cfx
check 1 "cfdp packet package refused" $B cfdp --package constraints/s1/gate-s1-v1.json --pdus $CF/good.cfdp --out-dir $T/cfy
grep -q "not for CFDP" $T/out.txt || { echo "cli: cfdp with a packet package gave no reason"; cat $T/out.txt; fail=1; }
# --content-config / --content-annot: the packet check gets the packet gate's settings and the cargo's annotation
python3 -c "
import json, struct, sys
sys.path.insert(0, '../prepare')
import cfdp_pdus
b = bytearray(open('$CF/cargo.dat', 'rb').read())
json.dump({'policy': {'expect_dtid': struct.unpack('>I', b[16:20])[0], 'expect_ecc': b[20], 'expect_rxch': b[21] & 15}},
          open('$T/s1cargo.json', 'w'))
p = 0
while p < len(b):
    b[p + 21] ^= 1
    p += struct.unpack('>H', b[p + 4:p + 6])[0] + 7
open('$T/chan.cfdp', 'wb').write(cfdp_pdus.capture(cfdp_pdus.transfer(bytes(b), 'excerpt-vv.dat')))"
CFC="$B cfdp --package constraints/cfdp/gate-cfdp-v2.json --content-package constraints/s1/gate-s1-v1.json"
check 0 "cfdp --content-config names a swapped channel" $CFC --pdus $T/chan.cfdp --content-config $T/s1cargo.json --out-dir $T/cfchan
grep -q "file_content_rejected" $T/out.txt || { echo "cli: cfdp --content-config: swapped channel not named"; cat $T/out.txt; fail=1; }
grep -q '^{"tier":0,.*"rule":"wrong_channel"' $T/cfchan/content/1/gate/verdicts.jsonl || { echo "cli: cfdp --content-config: no wrong_channel at packets T0"; fail=1; }
check 0 "cfdp without --content-config" $CFC --pdus $T/chan.cfdp --out-dir $T/cfchan0
! grep -q "file_content_rejected" $T/out.txt || { echo "cli: cfdp: swapped channel named without --content-config"; fail=1; }
head -c 286 tests/fixtures/s1real/excerpt-vv-annot.dat > $T/annot11.dat
check 0 "cfdp --content-annot names a mismatch" $CFC --pdus $CF/good.cfdp --content-annot $T/annot11.dat --out-dir $T/cfannot
grep -q '^{"tier":2,.*"rule":"packet_count_mismatch"' $T/cfannot/content/1/gate/verdicts.jsonl || { echo "cli: cfdp --content-annot: no packet_count_mismatch"; fail=1; }
check 1 "cfdp --content-config missing" $CFC --pdus $CF/good.cfdp --content-config $T/nope.json --out-dir $T/cfx
grep -q "cannot read $T/nope.json" $T/out.txt || { echo "cli: cfdp --content-config missing: no reason"; cat $T/out.txt; fail=1; }
check 1 "cfdp --content-annot missing" $CFC --pdus $CF/good.cfdp --content-annot $T/nope-annot.dat --out-dir $T/cfx
grep -q "cannot read $T/nope-annot.dat" $T/out.txt || { echo "cli: cfdp --content-annot missing: no reason"; cat $T/out.txt; fail=1; }
check 1 "cfdp --content-config without --content-package" $B cfdp --package constraints/cfdp/gate-cfdp-v2.json --pdus $CF/good.cfdp --content-config $T/s1cargo.json --out-dir $T/cfx
grep -q "need a content package" $T/out.txt || { echo "cli: cfdp --content-config alone: no reason"; cat $T/out.txt; fail=1; }
check 1 "cfdp --content-annot naming a folder" $CFC --pdus $CF/good.cfdp --content-annot $T --out-dir $T/cfx
grep -q "cannot read $T" $T/out.txt || { echo "cli: cfdp --content-annot folder: no reason"; cat $T/out.txt; fail=1; }
LONG=$T/$(python3 -c "print('x' * 300)")
check 1 "cfdp --content-annot path too long" $CFC --pdus $CF/good.cfdp --content-annot $LONG --out-dir $T/cfx
grep -q "path longer than 255 octets" $T/out.txt || { echo "cli: cfdp: a long path gave no reason"; cat $T/out.txt; fail=1; }
# annexa-node s1echo: radar samples out of echo packets (the 48 real packets of the fixture)
RF=tests/fixtures/s1real/excerpt-vv.dat
check 0 "s1echo check" $B s1echo check $RF
grep -q "echo packets 48: decoded 48, failed 0" $T/out.txt || { echo "cli: s1echo check: not 48 decoded"; cat $T/out.txt; fail=1; }
check 0 "s1echo index" $B s1echo index $RF
[ "$(wc -l < $T/out.txt)" -eq 49 ] || { echo "cli: s1echo index: not a header and 48 lines"; fail=1; }
grep -q "	11	12070	12	" $T/out.txt || { echo "cli: s1echo index: swath 11, 12070 quads, BAQ mode 12 not printed"; fail=1; }
rm -f $T/echo.c64
check 0 "s1echo decode" $B s1echo decode $RF 0 5 $T/echo.c64
[ "$(wc -c < $T/echo.c64)" -eq $((5 * 12070 * 16)) ] || { echo "cli: s1echo decode: not 5 rows of 12070 quads"; fail=1; }
check 0 "s1echo decode appends" $B s1echo decode $RF 0 2 $T/echo.c64
[ "$(wc -c < $T/echo.c64)" -eq $((7 * 12070 * 16)) ] || { echo "cli: s1echo decode: did not append"; fail=1; }
check 1 "s1echo decode at a wrong offset" $B s1echo decode $RF 5 1 $T/echo2.c64
check 1 "s1echo missing file" $B s1echo check $T/nope.dat
head -c 30000 $RF > $T/cut.dat
check 1 "s1echo check on a cut file" $B s1echo check $T/cut.dat
# found by the independent review of 2026-11-19
: > $T/empty.dat
check 1 "s1echo check on an empty file" $B s1echo check $T/empty.dat
cat $RF $RF > $T/twice.dat                      # larger than the 1 MiB read window: packets cross its edge
check 0 "s1echo check across the read window" $B s1echo check $T/twice.dat
grep -q "echo packets 96: decoded 96, failed 0" $T/out.txt || { echo "cli: s1echo check: not 96 decoded across the window"; cat $T/out.txt; fail=1; }
OFF=$($B s1echo index $RF | awk 'NR==42 {print $2}')
rm -f $T/one.c64 $T/two.c64
check 0 "s1echo decode, packet 41" $B s1echo decode $RF $OFF 3 $T/one.c64
check 0 "s1echo decode, the same packet beyond the window edge" $B s1echo decode $T/twice.dat $((770348 + OFF)) 3 $T/two.c64
cmp -s $T/one.c64 $T/two.c64 || { echo "cli: s1echo decode: other samples beyond the read window"; fail=1; }
rm -f $T/part.c64
check 1 "s1echo decode of more packets than there are" $B s1echo decode $RF 0 49 $T/part.c64
[ ! -e $T/part.c64 ] || { echo "cli: s1echo decode: a failed decode left output behind"; fail=1; }
rm -f $T/bad.c64
for bad in -1 "" 99999999999999999999999999 12x 770349; do
    check 1 "s1echo decode OFFSET '$bad'" $B s1echo decode $RF "$bad" 1 $T/bad.c64
done
for bad in 0 -3 "" 99999999999999999999 2x; do
    check 1 "s1echo decode COUNT '$bad'" $B s1echo decode $RF 0 "$bad" $T/bad.c64
done
[ ! -e $T/bad.c64 ] || { echo "cli: s1echo decode: output after a refused argument"; fail=1; }
# a packet whose user data is 4 octets longer than its samples: check counts it failed, decode refuses it
python3 -c "
import sys
b = bytearray(open('$RF', 'rb').read())
n = int.from_bytes(b[4:6], 'big') + 7
p = b[:n] + bytes(4)
p[4:6] = (n + 4 - 7).to_bytes(2, 'big')
open('$T/long.dat', 'wb').write(p)"
check 3 "s1echo check on a packet with trailing user data" $B s1echo check $T/long.dat
rm -f $T/long.c64
check 1 "s1echo decode refuses what check fails" $B s1echo decode $T/long.dat 0 1 $T/long.c64
[ ! -e $T/long.c64 ] || { echo "cli: s1echo decode: wrote a packet that check fails"; fail=1; }
[ $fail -eq 0 ] && echo "cli: all passed"
exit $fail
