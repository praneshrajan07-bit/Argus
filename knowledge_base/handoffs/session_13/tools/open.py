"""Run one pytest file and list every sentence that was left open or refuted while it ran, with how often."""
import collections, sys, pytest
import argus_verify.open_statements as o, argus_verify.verifier as v
seen = collections.Counter()
real = o.review_free_text
def spy(proposal, ledger, **kw):
    found, refuted = real(proposal, ledger, **kw)
    for s in found: seen["open", s.field.split("[")[0], s.text.strip()[:150], s.reason[:110]] += 1
    for r in refuted: seen["REFUTED", r.field.split("[")[0], r.text.strip()[:150], r.problem.found[:150]] += 1
    return found, refuted
v.review_free_text = spy
rc = pytest.main([*sys.argv[1:], "-q", "--no-header", "-p", "no:cacheprovider", "--tb=line"])
for k, n in seen.most_common(400): print(n, *k, sep=" | ")
