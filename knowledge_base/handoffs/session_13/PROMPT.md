Mode: BUILD. The plan is approved. Carry it all the way to the end.

You are taking over ARGUS from an earlier Claude Code session on another account. You have none of its memory. Everything you need is in the repository.

**What ARGUS is for:** it checks a suspicious activity report (SAR) against the bank's own records before a person signs it, for the compliance officer or quality reviewer whose name goes on it. It must never (1) show a green mark on a statement it has not checked, (2) call a report ready that FinCEN would reject, (3) send a customer's data anywhere.

## Start here

1. Work on the branch `check-any-report` of `https://github.com/praneshrajan07-bit/Argus` (private). If this folder is already that project, fetch from `origin` and switch to the branch. If not, clone it. If there is no `.venv`, follow "Setting up on a new computer" in `HANDOFF.md`. Commit on this branch.
2. Read these in full, in this order, from `knowledge_base/handoffs/session_13/`: `PLAN.md`, `MANDATE.md`, `HANDOFF.md`. Then `CLAUDE.md` in the project root. `HANDOFF.md` says what the other files there are for; open them when you need them. If that folder is missing, you are on the wrong branch.
3. Check the state before you trust it: `git log main..HEAD`, `git status`, then
   `.venv/Scripts/python.exe scripts/score_report_check.py --workers 3`
   It should end with 481 of 710 true sentences confirmed and nothing marked wrongly. If anything differs from the handoff, the code is right and the handoff is wrong. Tell me what differed and go on.

## What I have decided

- Yes to one job in front, with everything else kept behind it.
- Yes to pushing this branch to `origin` and opening a **draft** pull request, so that the heavy tests run on GitHub.
- Yes to `wasm-unsafe-eval` on the new page. `unsafe-eval` stays banned.
- **Never** merge to `main`: a green `main` deploys to production by itself. Never make the repository public, publish the package or put the page live. Those are mine.
- The mandate opens with "Mode: GATED" and asks for a plan first. That part is finished. Do not plan again or ask me to approve the plan again.

## What to do, in this order

1. **Finish the checker (stage 2).** Fix the two known wrong marks at the top of `ENGINE_NEXT.md`, each with a test. Then teach it the missing sentence forms until `test_most_labelled_sentences_are_settled` passes at its present bar of 70%.
2. **Finish stage 1:** a FinCEN file with 0 errors against the official schema and an honest "ready" label, goAML marked as a draft, structuring that counts only cash, an edited exported page that turns red in a real browser, no false badges or figures, the true Apache-2.0 text, one version number.
3. **Make the checker reachable (stages 2 and 3):** `argus verify report.txt --ledger statement.csv`, Word files, one plain question when a column is unclear, the Python exports and the MCP server. One engine for all of them.
4. **Push and open the draft pull request** once 1 to 3 hold, and fix what GitHub finds.
5. **Run the third blind exam** as `ENGINE_NEXT.md` describes. Record its first score whatever it is.
6. **Stages 4 to 8** as `PLAN.md` describes, each with its check. In stage 8, stop when two rounds in a row find nothing worth fixing.
7. **The final account** as section 7 of `MANDATE.md` asks: ready or not and for whom, the scorecard, one row per promise, every change, what is worse or unproven, what only real people can settle, the pitch, the demonstration and the one-page script for real reviewers.

A stage is finished when its check in `PLAN.md` has been run and has passed, and the work is committed.

## Rules that hold throughout

- Follow `CLAUDE.md`. This is a 14 GB laptop: no full test suite, coverage run or Docker here. Run single test files, at most six at a time, and leave the rest to GitHub.
- Never weaken a check, lower a bar or edit an expected result to make something pass. If a check is wrong, show me why before you change it.
- After every change to the checker, run the scoring script and `tools/mutate.py`, and read what stays green. A false green is the worst fault this product can have.
- Put no real customer data or real SAR anywhere. All samples are invented or published by FinCEN.
- You may use fresh helpers for the blind exams and the newcomer tests. They must not see the project's notes, and you must say plainly that they are not people.
- Say what failed, what you did not run and what you are guessing. Never let an estimate stand as a result.
- After each stage, bring `HANDOFF.md` up to date, commit and push, so the work can move again at any moment.

Ask me only about something that cannot be undone, about money or accounts, or about a choice only I can make, and carry on with the rest while you wait. Otherwise do not stop at a plan, an offer or a list of what remains. Begin now.
