# Tools from the last session

Run them from the project root, with `PYTHONPATH=. PYTHONIOENCODING=utf-8` and `.venv/Scripts/python.exe`.

| File | What it does |
|---|---|
| `why.py <export.csv> "sentence"` | Shows every way one sentence is read and what each reading finds. Start here when a sentence is judged wrongly. |
| `open_true.py [set ...]` | Lists every true practice sentence that is still handed to a person. |
| `mutate.py <base> ...` | Changes one fact in each confirmed sentence and lists changes that stay green. `<base>` is a path without `.csv`. |
| `rows.py <export.csv>` | Shows how an export is read. |
| `runot.sh <test names>` | Runs test files side by side and lists every sentence left open while they ran. |
| `jspy.py <script> <args>` | The same list for a script, such as `scripts/verify_e2e_journeys.py --only J2`. |
| `val2.py <xsd folder> EFL_SARXBatchSchema.xsd <file.xml>` | Checks a filing against FinCEN's official schema. Needs `lxml` in a venv of its own, not in the project. |
| `valid_sar.py <out.xml>` | Builds a small filing that passed that schema with 0 errors. The pattern for `fincen_xml.py`. |
| `prose.py`, `tamper.py`, `arith.py` | The probes behind the first findings (26 untrue sentences, sealed-file edits, FinCEN's own arithmetic). |

`scripts/score_report_check.py`, in the project itself, scores every labelled set in seconds.
