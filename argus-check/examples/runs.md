# Should we spend a week on the automatic runs?

The tests are the weak point, not the releases, and whether they deserve a week depends on why they fail. There were 34 test runs and 11 release runs. Of the 34 test runs, 16 were failures, 16 were successes and two were cancelled runs. Of the 11 release runs, seven were successes, three were skipped runs and one was a failure. The 45 runs were started on five different days.

Waiting for a pass is slow, and it has become slower again. The average passing test was 17.3 minutes. No passing test was under 10 minutes. The longest passing test was 29.8 minutes, started on December 14, 2026. The average passing test started on December 21, 2026 was 12.9 minutes. The average passing test started on December 26, 2026 was 20.0 minutes. The runs totaled 512.6 minutes. By amount, failures made up 37.1 percent of all runs.

The failures tell two different stories. Nine of the 23 test runs in the main branch were failures. The average failing test in the main branch was 6.7 minutes. Seven of the 11 test runs in the check-any-report branch were failures. The average failing test in the check-any-report branch was 17.4 minutes. A late failure costs the most, because the whole wait starts again. Three of the 16 failing tests were under 2 minutes. Of the 17 failures, one was started on December 14, three on December 20, five on December 21, five on December 25 and three on December 26, 2026.

Why a run failed is not in the table. If the tests caught real mistakes, they did their job, and the week would be better spent on speed. If the runs broke by themselves, nobody can trust them, and the week is well spent. Someone who knows the project should read the logs of the failed test runs first.

## Words

- Covers: December 14, 2026 to December 26, 2026
- Runs: any row, amount in Minutes, verb "started"
- Test runs: Workflow is "Tests", amount in Minutes
- Release runs: Workflow is "Release", amount in Minutes
- Failures: Result is "failure", amount in Minutes, verb "started"
- Successes: Result is "success", amount in Minutes
- Cancelled runs: Result is "cancelled", amount in Minutes
- Skipped runs: Result is "skipped", amount in Minutes
- Passing tests: Workflow is "Tests", Result is "success", amount in Minutes, verb "started"
- Failing tests: Workflow is "Tests", Result is "failure", amount in Minutes
