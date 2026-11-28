#!/bin/sh
# annexa-node cfdpd end to end on loopback, in enforce mode: a legal transfer and an attacked
# one (forged_first, as another transfer) sent one PDU per datagram; the next hop gets exactly
# the legal transfer's PDUs, byte for byte, in order, and nothing of the attacked one. Then
# half a legal transfer and SIGTERM: closed as incomplete, nothing forwarded.
# Exit codes are cgate_exit_code's: 3 when a file was kept back. Forwarding is paced
# (--rate 2000000): a burst of at most 64 kB, so the next hop's socket never has to hold a
# whole transfer (Linux caps one at about 212 kB, and udp_sink writes a file per datagram).
B=build/$(uname -s)-$(uname -m)
T=build/tmp/cfdpd_loop
CF=build/tmp/cfdp
IN=15656; OUT=15657                      # not gate_loop.sh's 15556/15557
rm -rf $T; mkdir -p $T/pkg
fail=0
# the CFDP package with every tier in enforce mode (a copy: constraints/ never changes)
cp constraints/cfdp/* $T/pkg/
sed 's/"mode": "measure"/"mode": "enforce"/' constraints/cfdp/gate-cfdp-v2.json > $T/pkg/gate-cfdp-v2.json
$B/annexa-node rehash $T/pkg/gate-cfdp-v2.json > /dev/null || { echo "cfdpd_loop: rehash failed"; exit 1; }
# one file per PDU; SEQ other than 0 gives the PDUs that transfer sequence number
split() {   # CAPTURE DIR SEQ
  python3 -c '
import os, struct, sys
src, out, seq = sys.argv[1], sys.argv[2], int(sys.argv[3])
b = open(src, "rb").read()
os.makedirs(out, exist_ok=True)
at = k = 0
while at + 4 <= len(b):
    n = struct.unpack(">I", b[at:at + 4])[0]
    p = bytearray(b[at + 4:at + 4 + n])
    at += 4 + n
    k += 1
    if seq:
        assert p[3] == 0x13 and not p[0] & 2   # 2-octet entity IDs, 4-octet sequence number, no CRC
        p[6:10] = struct.pack(">I", seq)
    open("%s/%04d.bin" % (out, k), "wb").write(p)
' "$@"
}
split $CF/good.cfdp $T/legal 0 && split $CF/forged_first.cfdp $T/attack 2 || { echo "cfdpd_loop: cannot split the captures"; exit 1; }
LEGAL=$(ls $T/legal/*.bin)
ATTACK=$(ls $T/attack/*.bin)
nlegal=$(echo $LEGAL | wc -w)

# start the next hop and cfdpd; wait for cfdpd's start line. The sink would wait 60 s for
# traffic, longer than a whole case: it is still listening when cfdpd stops (checked), and
# is stopped once what it got has stopped growing.
start() {   # OUT-DIR SINK-DIR LOG
  $B/tools/udp_sink $OUT $2 60 & SINK=$!
  $B/annexa-node cfdpd --package $T/pkg/gate-cfdp-v2.json --config config/gate-cfdp.json --listen $IN \
      --forward 127.0.0.1:$OUT --out-dir $1 --rate 2000000 > $3 2>&1 & D=$!
  for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    grep -q "annexa-node cfdpd: listening on $IN, forwarding to 127.0.0.1:$OUT" $3 && return 0
    sleep 0.25
  done
  echo "cfdpd_loop: cfdpd did not start"; cat $3; fail=1
}
stop() {    # SINK-DIR; sets rc
  sleep 1
  kill -0 $SINK 2> /dev/null || { echo "cfdpd_loop: the sink stopped listening before cfdpd did"; fail=1; }
  kill -TERM $D; wait $D; rc=$?
  # cfdpd has sent everything it will; the sink has it once its folder stops growing for 1 s
  n=-1; i=0
  while [ $i -lt 20 ]; do
    m=$(ls $1 2> /dev/null | wc -l); [ "$m" -eq "$n" ] && break
    n=$m; i=$((i + 1)); sleep 1
  done
  kill -0 $SINK 2> /dev/null || { echo "cfdpd_loop: the sink stopped on its own"; fail=1; }
  kill $SINK; wait $SINK 2> /dev/null
}
has() { grep -q "$2" $1/gate/summary.json || { echo "cfdpd_loop: $3: summary has no $2"; cat $1/gate/summary.json; fail=1; }; }

# a legal transfer and an attacked one
start $T/out1 $T/sink1 $T/cfdpd1.log
$B/tools/udp_send 127.0.0.1 $IN $LEGAL $ATTACK
stop $T/sink1
got=$(ls $T/sink1 | wc -l)
[ "$got" -eq "$nlegal" ] || { echo "cfdpd_loop: sink got $got datagrams, the legal transfer has $nlegal"; fail=1; }
i=0
for f in $LEGAL; do                       # byte for byte, in order
  i=$((i + 1)); s=$(printf "%s/%06d.bin" $T/sink1 $i)
  cmp -s "$f" "$s" || { echo "cfdpd_loop: datagram $i differs ($f)"; fail=1; break; }
done
[ "$rc" -eq 3 ] || { echo "cfdpd_loop: cfdpd exit $rc, expected 3 (a file kept back)"; cat $T/cfdpd1.log; fail=1; }
has $T/out1 '"delivered":1,' "legal and attacked"
has $T/out1 '"quarantined":1,' "legal and attacked"
has $T/out1 '"capture":"udp:15656"' "legal and attacked"
cmp -s $T/out1/inbox/excerpt-vv.dat $CF/cargo.dat || { echo "cfdpd_loop: the delivered file is not the cargo"; fail=1; }

# SIGTERM with half a legal transfer open
HALF=$(echo $LEGAL | tr ' ' '\n' | head -n $((nlegal / 2)))
start $T/out2 $T/sink2 $T/cfdpd2.log
$B/tools/udp_send 127.0.0.1 $IN $HALF
# a port in use (the sink's): cfdpd cannot listen, exits 1 and writes no summary
$B/annexa-node cfdpd --package $T/pkg/gate-cfdp-v2.json --listen $OUT --forward 127.0.0.1:$IN --out-dir $T/out3 > $T/cfdpd3.log 2>&1
rc3=$?
stop $T/sink2
[ "$rc3" -eq 1 ] || { echo "cfdpd_loop: port in use: cfdpd exit $rc3, expected 1"; cat $T/cfdpd3.log; fail=1; }
grep -q "cannot bind udp port $OUT" $T/cfdpd3.log || { echo "cfdpd_loop: port in use: no reason given"; cat $T/cfdpd3.log; fail=1; }
[ ! -e $T/out3/gate/summary.json ] || { echo "cfdpd_loop: port in use: a summary was written"; fail=1; }
got=$(ls $T/sink2 | wc -l)
[ "$got" -eq 0 ] || { echo "cfdpd_loop: SIGTERM: sink got $got datagrams, expected none"; fail=1; }
[ "$rc" -eq 3 ] || { echo "cfdpd_loop: SIGTERM: cfdpd exit $rc, expected 3 (the open transfer kept back)"; cat $T/cfdpd2.log; fail=1; }
has $T/out2 '"complete":0,' "SIGTERM"
has $T/out2 '"file_incomplete":1' "SIGTERM"
has $T/out2 '"delivered":0,' "SIGTERM"
has $T/out2 '"forwarded_pdus":0,' "SIGTERM"
[ ! -e $T/out2/inbox/excerpt-vv.dat ] || { echo "cfdpd_loop: SIGTERM: half a file in the inbox"; fail=1; }

[ $fail -eq 0 ] && echo "cfdpd_loop: all passed"
exit $fail
