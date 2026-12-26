"""Show how one sentence is read. why.py file.csv "sentence" [subject_id=..]"""
import sys, pathlib
from argus_verify.adapters.statement import read_statement
from argus_verify.report_check import _Judge, _judge_reading, check_text
from argus_verify.report_grammar import Parser, tokenize, TooLong
from argus_verify.report_records import Records
from argus_verify.report_text import StatementReader, join_date_ranges, plain, settle_years
f = sys.argv[1]
if f.endswith('unit21_alert.csv'):
    from argus_verify.kernel import coerce_ledger
    rec = Records(coerce_ledger(pathlib.Path(f), intake_map='auto', namespace='cli_ledger'), subject_id='ENT-APEX-TRADING')
else: rec = Records(read_statement(pathlib.Path(f)).ledger)
for text in sys.argv[2:]:
    flat = plain(text); facts = StatementReader().read(flat, 0, len(flat), only_values=True); settle_years(facts, covered=(rec.first, rec.last), fallback_year=None)
    facts = [x for x in join_date_ranges(flat, facts) if x.kind != 'RANGE']
    toks = tokenize(flat, 0, len(flat), facts, rec); print('\n>>', text); print('  ', ' '.join(f"{t.kind}[{t.text}]" if t.kind != 'w' else t.text for t in toks))
    p = Parser(toks, printed=rec.printed, account_words=rec.account_words, home_known=rec.home_known, pronoun_safe=True, memo_words=rec.memo_words); j = _Judge(flat, rec); n = 0; seen=set()
    try:
        for claims in p.sentences():
            if claims in seen: continue
            seen.add(claims); n += 1
            truth, rows, problems, truths = _judge_reading(j, claims)
            if n <= 6 or truth:
                print('  -', truth, truths, [r.row_number for r in rows], [x.found[:110] for x in problems])
                for c in claims:
                    g = c.group; print('       ', c.form, g and (g.quant, g.number, g.pick, g.label, [(x.kind, getattr(x.value,'key',None) or getattr(x.value,'amount',None) or (sorted(x.value) if isinstance(x.value, frozenset) else str(x.value)[:60])) for x in g.conds], [m.role for m in g.bits.measures], len(g.bits.lists)), '| scope', [(x.kind, getattr(x.value,'key',None) or getattr(x.value,'amount',None) or (sorted(x.value) if isinstance(x.value, frozenset) else str(x.value)[:60])) for x in c.scope.conds], [m.role for m in c.scope.measures], len(c.scope.lists))
            if n > 60: break
    except TooLong: print('   TOO LONG')
    print('   readings', n, 'steps', p.steps, '->', [ (s.status, s.reason[:140]) for s in check_text(text, rec).statements])
