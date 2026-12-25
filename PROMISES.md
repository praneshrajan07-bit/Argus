# What ARGUS promises, and what proves it

`python scripts/verify_promises.py` runs every command below and fails when one fails, when a promise in the [README](README.md) has no proof here, or when a proof here belongs to no promise there. It runs on every change and before every release.

| Promise | What it says | The command that proves it |
|---|---|---|
| <a id="p1"></a>P1 | It takes your report and statement as they are, and finds the planted mistakes. | `python -m pytest -q tests/test_report_files.py -k "newcomers_files or same_three_mistakes or asks_and_does_not_guess"` |
| <a id="p2"></a>P2 | On every labelled sentence here: nothing untrue or unprovable agrees, nothing true is wrong. | `python scripts/score_report_check.py` |
| <a id="p3"></a>P3 | The result of the latest blind round is the one the README states. | `python scripts/verify_promises.py --latest-round` |
| <a id="p4"></a>P4 | The same report and records always give the same result, and no AI takes part. | `python scripts/verify_promises.py --same-result` |
| <a id="p5"></a>P5 | It finds impossible numbers without records in FinCEN's own teaching reports. | `python -m pytest -q tests/test_report_check.py -k fincen_samples_need_no_records` |
| <a id="p6"></a>P6 | In the browser nothing is sent anywhere, it works without a network, and every control does something. | `node web/scripts/try_the_page.mjs` |
| <a id="p7"></a>P7 | An open statement blocks signing, and one changed byte is noticed. | `python -m pytest -q tests/test_signed_review.py -k "blocks_signing or nobody_compared or changed_byte or sealed_again"` |
| <a id="p8"></a>P8 | A filing is ready only when it passes FinCEN's schema and nothing required is missing. | `python -m pytest -q tests/test_signed_review.py tests/test_fincen_filing.py -k "filing or ready or schema"` |
| <a id="p9"></a>P9 | Only cash is called structuring. | `python -m pytest -q tests/test_structuring_is_cash.py` |
