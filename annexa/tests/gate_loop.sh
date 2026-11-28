#!/bin/sh
# The daemon end to end on loopback: every datagram (recorded bundles and garbage) is
# forwarded byte for byte, and each gets one record (gate_forwards_garbage).
B=build/$(uname -s)-$(uname -m)
T=build/tmp/gate_loop
rm -rf $T; mkdir -p $T/runs/r1 $T/sink $T/garbage
mkdir -p $T/constraints && cp -R constraints/bp $T/constraints/bp   # the gate writes status-n2.jsonl next to its package
T0=$(date +%s)
cat > $T/runs/r1/contacts.json <<J
{"label": "r1", "T0": $T0, "contacts": [{"name": "C1", "from": 1, "to": 2, "start": $((T0 - 5)), "end": $((T0 + 60)), "rate": 100000}]}
J
echo r1 > $T/runs/CURRENT
cat > $T/gate.json <<J
{"node": 2, "peers": {"127.0.0.1": 1}, "routes": {"1": [1], "3": [3]},
 "contact_plan": "{run}/contacts.json", "constraints": "$T/constraints/bp/gate-v1.json",
 "ingress": {"udp_in": 15556}, "egress": {"udp_out": "127.0.0.1:15557"}, "product": "snt2",
 "limits": {"max_sets": 16, "max_frags": 16, "max_unit": 65536, "max_events": 64, "budget": 1000000, "checkpoint_delay": 2.0},
 "policy": {"on_timeout": "release"}}
J
printf 'not cbor at all' > $T/garbage/a.bin
printf '\237\212\007' > $T/garbage/b.bin
head -c 300 /dev/urandom > $T/garbage/c.bin
$B/tools/udp_sink 15557 $T/sink 3 & SINK=$!
$B/annexa-node run --config $T/gate.json --runs $T/runs > $T/daemon.log 2>&1 & D=$!
sleep 1
FILES=$(ls tests/fixtures/ion-run-v1/sender/bundles/*.bin | head -24)
$B/tools/udp_send 127.0.0.1 15556 $FILES $T/garbage/a.bin $T/garbage/b.bin $T/garbage/c.bin
sleep 1
kill -TERM $D; wait $D; rc=$?
wait $SINK
fail=0
sent=$(echo $FILES | wc -w); sent=$((sent + 3))
got=$(ls $T/sink | wc -l)
[ "$got" -eq "$sent" ] || { echo "gate_loop: sink got $got datagrams, sent $sent"; fail=1; }
# byte for byte, in order
i=0
for f in $FILES $T/garbage/a.bin $T/garbage/b.bin $T/garbage/c.bin; do
  i=$((i + 1)); s=$(printf "%s/%06d.bin" $T/sink $i)
  cmp -s "$f" "$s" || { echo "gate_loop: datagram $i differs ($f)"; fail=1; break; }
done
lines=$(wc -l < $T/runs/r1/n2/features.jsonl)
[ "$lines" -eq "$sent" ] || { echo "gate_loop: $lines feature records, expected $sent"; fail=1; }
bad=$(grep -c decode_error $T/runs/r1/n2/features.jsonl)
[ "$bad" -eq 3 ] || { echo "gate_forwards_garbage: $bad decode_error records, expected 3"; fail=1; }
[ "$rc" -eq 0 ] || { echo "gate_loop: daemon exit $rc"; cat $T/daemon.log; fail=1; }
[ $fail -eq 0 ] && echo "gate_loop: all passed"
exit $fail
