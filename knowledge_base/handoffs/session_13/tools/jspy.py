import collections, sys, runpy, atexit
import argus_verify.open_statements as o, argus_verify.verifier as v
seen = collections.OrderedDict()
real = o.review_free_text
def spy(p, l, **kw):
    f, r = real(p, l, **kw)
    for s in f: seen[(p.case_id, "open", s.field, s.text[:170], s.reason[:90])] = 1
    for s in r: seen[(p.case_id, "REFUTED", s.field, s.text[:170], s.problem.found[:120])] = 1
    return f, r
v.review_free_text = spy
atexit.register(lambda: [print("@@", *k, sep=" | ") for k in seen])
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
