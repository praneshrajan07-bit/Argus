---
name: proven-report
description: Write a report, summary or finding about a table (CSV, export, statement, log) in which every fact is proven against the rows and no kind of row is left out. Use when somebody will sign, send or act on what you write about data, or asks for a report they can check.
---

# A report that proves itself

A small program without any AI, `argus-check`, reads each of your sentences and holds it against the table. You write until it agrees. What no table can show stays marked for the person who signs.

1. Get the table as a CSV file. From a spreadsheet, export the sheet; do not retype it.
2. Call `argus_guide` once and read all of it. The sentences have to be in its forms.
3. Call `argus_look` with the full path of the file. Decide what the reader needs to know before you write a word.
4. Write the report as Markdown and end it with `## Words`. Lead with what matters. Facts go into the forms, one subject in a sentence. Judgements, doubts, questions and advice go into sentences of their own, without figures.
5. Call `argus_check` with the paths. Repair every sentence that is wrong. Say every fact that is "not proven" in one of the forms. Give every kind of row that is left out its sentence. Read "the table in its own words": what is large there and has another name in your report, or none, is what the person will ask about first. Name whoever has a tenth of the money or more: "not named" is on the first line that the person sees.
6. Read "to confirm" as well. These are the points that the proofs take for granted: one row is one visit, this date is the day of the returns, these amounts can be added up. Where the table speaks against one, such as "One row is one patient. The table: Name says Ana Ruiz (3)", your word is wrong. Change it. Never leave a point that you know to be false.
7. Repeat until nothing is wrong and nothing important is left out.
8. Call `argus_page` and give the person that file. Tell them in two or three lines: how many sentences are proven, which points they have to confirm because you could not know them, which sentences are theirs to judge, and which of your names could be disputed. Do not tell them that the report is right: they have to be able to see it.

Never say that a sentence was verified when it is listed as "for a person". Never change a definition so that a sentence comes out right: a definition has to mean what its name says. If a fact cannot be said in the forms, leave it to the person and say so.

If the tools are missing, the same works on the command line: `argus-check guide`, `argus-check look table.csv`, `argus-check check report.md table.csv`, `argus-check page report.md table.csv -o proof.html`.
