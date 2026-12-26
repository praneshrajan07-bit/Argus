# Where these files come from

| Folder | What it is | Where it comes from |
|---|---|---|
| `fincen_samples/` | The narratives FinCEN publishes to teach banks how to write one: 17 from its 2003 guidance, 4 from its current page. Text unchanged. | [2003 guidance](https://www.irs.gov/pub/irs-tege/itg_sarc_prep.pdf) and [current page](https://www.fincen.gov/resources/sar/sar-narratives-best-practices/), both read on 25 December 2026. Works of the United States Government, not under copyright there. |
| `report_sentences/` | Bank exports, each with a list of sentences about it. `T` the export shows it, `F` the export shows something else, `U` the export cannot show it. | Written for this project by AI helpers who had not seen how the checker works. All people, firms and accounts are invented. |
| `report_paragraphs/` | Bank exports, each with paragraphs about it, one labelled sentence per line. | Written like `report_sentences/`. |
| `report_own/` | More exports with sentences, in the same form. | Written by the AI that works on the checker, a few at a time, scored before anything was changed because of them. In the first two rounds 27 of 58 and 27 of 58 true sentences were confirmed, 3 and 2 were wrongly marked false, and none of the 44 others was confirmed. In the later rounds, `own7` to `own11`, the first score was 46 of 60, 28 of 45, 25 of 40, 28 of 40 and 8 of 37 true sentences, with 2, 2, 0, 1 and 2 wrongly marked false. Most of the last file went unread because its amounts carry no currency sign. |
| `report_traps/` | More sentences about the exports in `report_sentences/`, each false or unprovable because of a small word: "all of the cash", "the only wire", "then", "to individuals". | Written by the AI that works on the checker, knowing how it works. They say what must never go wrong again, and nothing about how often it goes wrong on new sentences. |
| `newcomer_own/` | A report and statement that a test user, an AI helper who had never seen ARGUS, invented and brought along, with four planted mistakes. Their other sentences are in `report_paragraphs/newcomer_own.txt`: seven of the false ones were confirmed when they tried, at commit `fa8d8fd`. | Invented. |
| `newcomer_excel/` | A Word report and an Excel statement by another such test user, laid out as banks export them, with four planted mistakes. At commit `4f4ba18` three false percentages were confirmed and four true sums marked wrong; those sentences are in `tests/test_report_context.py`. | Invented. |
| `newcomer/` | The report and statement a first-time user brought, with three planted mistakes. | Modelled on FinCEN's 2003 "Doe's Auto Sales" sample. |

## Practice and exams

The files `shop` and `case1` to `case17` were practice: the checker was built with them open, so passing them says nothing about new sentences.

The files named `exam_` were blind. Each round was written by new helpers and scored once, before anyone changed the checker because of it. The first scores are the only ones that say something about sentences the checker has never met. Afterwards the causes of the mistakes were fixed, and the files became practice too.

| Round | Files | Checker at commit | True sentences confirmed | True sentences wrongly marked false | False sentences caught | Untrue or unprovable sentences confirmed |
|---|---|---|---|---|---|---|
| 1 | `exam_a1` to `exam_b6` | `18539b2` | 59 of 120 | 13 of 120 | 64 of 90 | **1 of 150** |
| 2 | `exam_c1` to `exam_d6` | `5144985` | 53 of 120 | 3 of 120 | 59 of 90 | 0 of 150 |
| 3 | `exam_e1` to `exam_f6` | `d2e5433` | 48 of 120 | 5 of 120 | 47 of 90 | 0 of 150 |
| 4 | `exam_g1` to `exam_h6` | `6ae0fe2` | 69 of 120 | 4 of 120 | 68 of 90 | 0 of 150 |
| 5 | `exam_i1` to `exam_j6` | `fa8d8fd` | 79 of 120 | 3 of 120 | 62 of 90 | 0 of 150 |
| 6 | `exam_k1` to `exam_l6` | `4f4ba18` | 71 of 120 | 2 of 120 | 68 of 90 | 0 of 150 |
| 7 | `exam_m1` to `exam_n6` | `43c498a` | 66 of 120 | 10 of 120 | 70 of 90 | **2 of 150** |
| 8 | `exam_o1` to `exam_u6` | `0ceeed5` | 68 of 120 | 2 of 120 | 73 of 90 | 0 of 150 |

How blind they were: the writers were told to open no project file and reported that they had not. But a helper starts with the project's `CLAUDE.md`, the list of recent commits and the index of notes already in view, as one of them said in round 8. None of these says which sentences the checker can read. A writer from outside the project would be a better test.

Round 7 failed on one file, `exam_m2`. Its column `DC_IND` says C or D for money in and out. The checker did not know that name and asked whether all amounts were coming in or going out, a question to which neither answer was right. The row counts the worse answer, "coming in": 2 of 20 confirmed, 9 wrongly marked false, 2 untrue ones confirmed. The other five files came to 64 of 100, 1, and 0. With the column understood, the same version would have reached 77 of 120, 1, and 0 of 150, but that was found out afterwards and does not count.

The bar for a round is: none of the untrue or unprovable sentences confirmed, at most 2 of 120 true ones wrongly marked false, and at least 72 of 120 true ones confirmed. Every round missed it, rounds 5 and 6 by one sentence each and round 8 by four: in round 5 enough true ones were confirmed, but 3 instead of 2 were wrongly marked false; in round 6 only 2 were, but 71 instead of 72 were confirmed. Practice rounds before round 3 had scored 62 to 70 percent, so they are no guide to a blind one.

### Whole paragraphs

The rounds above judge one sentence at a time. A report is read as a whole, and "These deposits totaled $30,000" depends on what was said before. `report_paragraphs/` holds paragraphs whose labels are about each sentence as a reader understands it there. Each round was scored once, like the others:

| Round | Files | Checker at commit | True sentences confirmed | True sentences wrongly marked false | False sentences caught | Untrue or unprovable sentences confirmed |
|---|---|---|---|---|---|---|
| Paragraphs 1 | `exam_p1` to `exam_p3` | `6ae0fe2` | 37 of 83 | 5 of 83 | 11 of 47 | 0 of 78 |
| Paragraphs 2 | `exam_q1` to `exam_q3` | `fa8d8fd` | 42 of 87 | 0 of 87 | 12 of 48 | 0 of 81 |
| Paragraphs 3 | `exam_r1` to `exam_r3` | `4f4ba18` | 54 of 90 | 0 of 90 | 22 of 48 | 0 of 78 |
| Paragraphs 4 | `exam_s1` to `exam_s3` | `43c498a` | 49 of 79 | 1 of 79 | 16 of 44 | 0 of 74 |
| Paragraphs 5 | `exam_t1` to `exam_t3` | `0ceeed5` | 51 of 84 | 1 of 84 | 18 of 47 | 0 of 77 |

About half of the false sentences give a figure that is true of something else, such as the whole account. None of them was confirmed, but most were handed to a person instead of being marked false. In round 3 the writer was also asked for sentences about the whole account right after one about a day or a month, because a test user had got seven false ones confirmed that way at `fa8d8fd`.

What is not confirmed and not caught is handed to a person. To score any export and its sentences yourself: `python scripts/score_report_check.py <export.csv> <sentences.txt>`.
