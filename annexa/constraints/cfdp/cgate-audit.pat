# Self-audit of the CFDP gate: attack patterns over its own decision log of one transfer
# (the cgate.sem actions it performed, with TRANSFER, UNIT and TAINTED = TAINT after the
# action). These must never fire; if one does the gate has a bug and reports it.

# a file was delivered without its tier-2 check since the PDU that completed it
P(unchecked_deliver) = B('recv') . B(!'checkP2')* . B('deliver'),
# a file was delivered although an enforcing tier had tainted its transfer
P(deliver_tainted) = (B('flag0', [TAINTED > 0, 1]) + B('flag1', [TAINTED > 0, 1]) + B('flag2', [TAINTED > 0, 1]))
                     . B('*')* . B('deliver'),
