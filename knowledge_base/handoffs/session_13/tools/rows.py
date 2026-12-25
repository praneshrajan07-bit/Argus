import sys, pathlib
from argus_verify.adapters.statement import read_statement
from argus_verify.report_records import Records
for f in sys.argv[1:]:
    st = read_statement(pathlib.Path(f)); r = Records(st.ledger)
    print(f.split('/')[-1], st.columns, r.account_numbers, 'home', r.home_accounts)
    for x in r.rows: print('  ', x.day, x.amount, x.currency, x.kind, 'IN ' if x.inflow else 'OUT' if x.inflow is False else '?', '|', ' '.join(x.other), '|', ' '.join(x.place), '|', x.balance, x.check_number, 'LITTLE' if x.says_little else '', r.party_of(x))
