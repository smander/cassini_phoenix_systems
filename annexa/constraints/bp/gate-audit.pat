# Self-audit (Behavior Algebra attack patterns over the gate's own decision log,
# gate/decisions.ba). Each set's log is the sequence of gate.sem actions the
# interpreter performed for it, with SET, UNIT and TAINTED (TAINT after the action). In
# enforce mode these run after every decision and must never fire; if one does, the
# gate has a bug: it logs audit_violation and stops passing anything.

# a part was passed before its tier-0 check ran
P(unchecked_pass) = B('recv', [s == SET, 1]) . B(!'checkP0')* . B('pass', [SET == s, 1]),

# a part of a set was passed and an enforcing tier tainted the set later
P(leak_before_flag) = B('pass', [s == SET, 1]) . B('*')* .
                      (B('flag0', [SET == s && TAINTED > 0, 1]) + B('flag1', [SET == s && TAINTED > 0, 1])
                       + B('flag2', [SET == s && TAINTED > 0, 1])),

# a set an enforcing tier tainted was released anyway
P(release_after_flag) = (B('flag0', [s == SET && TAINTED > 0, 1]) + B('flag1', [s == SET && TAINTED > 0, 1])
                         + B('flag2', [s == SET && TAINTED > 0, 1])) . B('*')* . B('release', [SET == s, 1]),

# a unit T2 tainted was delivered to the application
P(deliver_rejected) = B('flag2', [u == UNIT && TAINTED > 0, 1]) . B('*')* . B('deliver', [UNIT == u, 1]),
