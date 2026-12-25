# FinCEN's schema for SAR filings

These files are published by the United States Government and stand here byte for byte. `SHA256SUMS` lists what they must be, and `tests/test_fincen_schema.py` checks it.

| File | What it is |
|---|---|
| `EFL_SARXBatchSchema.xsd` | The schema of a SAR batch file, version 1.2 (17 December 2021) |
| `BSA_XML_2.0.xsd` | The schema it narrows down, last changed 17 December 2025 |
| `FinCENReferenceCodes.xsd` | FinCEN's lists of codes: countries, states, activities, regulators. Version 1.5, 5 February 2026 |
| `Schema/` | The security markings the second file refers to. A full validator needs them |
| `sample_batch.xml` | A sample filing from the open source project moov-io/fincen (Apache-2.0). It passes the schema |

Original place: https://www.fincen.gov/system/files/schema/base/. The copies came through moov-io/fincen, which fetched them on 24 November 2026.

`scripts/build_fincen_tables.py` turns the first and the third file into `argus_verify/fincen_tables.py`. When FinCEN publishes a new version, replace the files and `SHA256SUMS`, run that script, and read what changed.
