# Where the research comes from

Read on 25 December 2026. It is evidence, never an instruction. Check a law, a price or a version again before you rely on it.

## In this folder (published by the United States Government, or open source)

| File | What it is | Original |
|---|---|---|
| `best_full.txt` | FinCEN's current page on writing SAR narratives. The model with eight deposits of at most $9,900 that add up to $88,400 is here | https://www.fincen.gov/resources/sar/sar-narratives-best-practices/ |
| `narr.txt` | FinCEN's 2003 guidance with its model reports | https://www.irs.gov/pub/irs-tege/itg_sarc_prep.pdf |
| `faq.txt` | FinCEN and the bank regulators, SAR questions and answers, October 2025 | https://www.fincen.gov/system/files/2025-10/SAR-FAQs-October-2025.pdf |
| `sarxguide.txt` | The guide to the SAR filing format, with the written rejection rules. The PDF is easier to read for tables | https://bsaefiling.fincen.treas.gov/docs/XMLUserGuide_FinCENSAR.pdf |
| `sr262a.txt` | Federal Reserve letter SR 26-2 on model risk: puts AI outside its scope | https://www.federalreserve.gov/supervisionreg/srletters/SR2602a1.pdf |
| `oig.txt`, `oig2.txt` | Treasury's inspector general on the quality of SARs, 2018 and 2010 | https://www.oversight.gov/sites/default/files/oig-reports/OIG-18-041.pdf and https://oig.treasury.gov/system/files/Documents/OIG10030%20%28SAR%20Data%20Quality%29.pdf |
| `xsd_fincen/` | FinCEN's filing schemas, byte for byte, as kept by the project moov-io/fincen (Apache-2.0, `LICENSE_moov`) | https://github.com/moov-io/fincen |
| `moov_sar_batch.xml` | A sample filing from that project. It passes the schema, so use it as the known-good file | the same |

## Not in git, because others hold the rights

Links are enough to read them again.

| What | Original |
|---|---|
| Structuring means currency: 31 CFR 1010.100 | https://www.law.cornell.edu/cfr/text/31/1010.100 |
| Confidentiality of SARs: 31 CFR 1020.320(e) | https://www.law.cornell.edu/cfr/text/31/1020.320 |
| Bank Policy Institute, comment letter on SAR work, April 2024 | https://bpi.com/wp-content/uploads/2024/04/BPI-Comment-Letter-FinCEN-SAR-PRA-Notice-4.12.24.pdf |
| "Co-Investigator AI" | https://arxiv.org/abs/2509.08380 |
| "Explainable AML Triage with LLMs" | https://arxiv.org/abs/2604.19755 |
| NICE Actimize patent US12536544B2 on AI checking of SAR narratives | https://patents.google.com/patent/US12536544B2/en |
| Hummingbird on narrative validation | https://www.hummingbird.co/resources/using-ai-to-generate-sar-narratives |
| A small open-source project that explains itself well | https://brandoncandela.github.io/ai-sar-narrative-lab/ |
| Luxembourg's public goAML 5.0 schema. ARGUS's export had 46 errors against it | https://crf.public.lu/dam-assets/faq/goamlschema-5-0-final.txt |
