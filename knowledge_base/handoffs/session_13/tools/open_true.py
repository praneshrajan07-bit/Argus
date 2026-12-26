"""Every true sentence that is not confirmed, by set. open_true.py [set ...]"""
import sys, pathlib
from concurrent.futures import ProcessPoolExecutor
def one(p):
    from argus_verify.adapters.statement import read_statement
    from argus_verify.report_check import check_text
    from argus_verify.report_records import Records
    r = Records(read_statement(p).ledger); out = []
    for line in p.with_suffix(".txt").read_text(encoding="utf-8").splitlines():
        k, _, t = line.partition("|")
        if k == "T":
            c = check_text(t.strip(), r)
            if c.verdict != "MATCHES": out.append((t.strip(), c.statements[0].reason[:110]))
    return p.stem, out
if __name__ == "__main__":
    base = pathlib.Path("tests/fixtures/report_sentences"); names = sys.argv[1:] or [p.stem for p in sorted(base.glob("*.csv"))]
    with ProcessPoolExecutor(4) as pool:
        for name, out in pool.map(one, [base / f"{n}.csv" for n in names]):
            for t, why in out: print(f"{name} | {t} | {'-' if why.startswith('I could not work') else why}")
