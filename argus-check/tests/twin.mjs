// Judges many reports with the JavaScript judge. One JSON object per line comes in, one goes out: {"report", "table", "words"}.
import { createInterface } from "node:readline";
import { CannotRead, judge } from "../argus_check/web/judge.js";

for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
  const { report, table, words } = JSON.parse(line);
  let answer;
  try {
    const { table: _, version, ...rest } = judge(report, table, words);
    answer = rest;
  } catch (problem) {
    if (!(problem instanceof CannotRead)) throw problem;
    answer = { refused: problem.message };
  }
  process.stdout.write(JSON.stringify(answer) + "\n");
}
