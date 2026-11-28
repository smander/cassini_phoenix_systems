# Self-audit of the stream gate: attack patterns over its own decision log (the
# sgate.sem actions it performed, with STREAM, UNIT and TAINTED = TAINT after the
# action). These must never fire; if one does the gate has a bug and reports it.

# the file was delivered without its tier-2 check
P(unchecked_deliver) = B('endOfStream') . B(!'checkP2')* . B('deliver'),
# the file was delivered although an enforcing tier had tainted the stream
P(deliver_tainted) = (B('flag0', [TAINTED > 0, 1]) + B('flag1', [TAINTED > 0, 1]) + B('flag2', [TAINTED > 0, 1]))
                     . B('*')* . B('deliver'),
