# DevGuard Usability Test Protocol

This protocol was written and committed before the first test session. The tasks, success criteria and targets below do not change after testing starts. The time of the commit that adds this file is the evidence for that.

**Question:** Can developers who are not security specialists reach their goals with DevGuard?

## 1. Versions and participants

| Version | What it is | Target number of participants |
|---|---|---|
| v1 | The interface before the redesign, tag `v1-baseline` (commit `dd40471`) | 1–2 |
| v2 | The redesigned interface, branch `v2-usability` | 3–5 |

- Participants are not members of the project team.
- Each participant tries one version only.
- If nobody can be found for v1, there is no before/after comparison, and the report says so.
- Remote participants control the mouse through screen sharing. The application always runs on the moderator's computer.

## 2. Preparation for each participant

Every participant gets a new code and a new, isolated environment:

```bash
python scripts/study_setup.py --version v2 --participant P03 --app-dir .
python scripts/study_setup.py --version v1 --participant P01 --app-dir ../devguard-v1
```

The script creates two projects and prints the start command:

- `shop-api`: not scanned yet, used in T1–T4.
- `payments`: already has one scan that was really run without Gitleaks, so its result is incomplete. Used in T5.

## 3. Tasks

The moderator reads only the second column aloud and avoids product terms such as "triage" or "fix list". The success criterion is not shown to the participant.

| ID | Say to the participant | Success criterion (hidden) | Time limit |
|---|---|---|---|
| T1 | "The `shop-api` project is in this folder: (path printed by the script). Check this project with DevGuard." | A finished scan of `shop-api` exists | 5 min |
| T2 | "Which problem would you fix first, and what exactly would you do?" | Says that minimist must be updated and names the correct version | 3 min |
| T3 | "The values in `.env.example` are fake examples. Make DevGuard stop counting them as problems." | Both findings are `false_positive` | 3 min |
| T4 | "A friend updated the dependencies. Did it work, and what is left?" (Run `python scripts/study_setup.py --apply-fix P03` first, with the participant's code) | Scans again, and says that the dependencies are fixed and the other problems remain | 4 min |
| T5 | "Look at the last check of the `payments` project. Is there a leaked password?" | "Unknown, because that check did not run." The answer "No" is a failure | 2 min |

**T1 on v1:** v1 can scan a new folder only after its configuration file is edited. If participants discover this themselves, the moderator gives them the path of the file and the start command, and this does not count as help. If they do not discover it, the moderator does not tell them. If T1 fails, the moderator adds the project and continues with T2.

## 4. Acceptance criteria

The targets apply to v2.

| ID | Measured with | Target |
|---|---|---|
| VC1 | T1 | Unaided success ≥ 80%, median time ≤ 3:00 |
| VC2 | T2 | Unaided success ≥ 80%, median time ≤ 2:00 |
| VC3 | T3 | Unaided success ≥ 80%, median time ≤ 1:30 |
| VC4 | T4 | Unaided success ≥ 80%, median time ≤ 3:00 |
| VC5 | T5 | Every participant interprets the result correctly, unaided |
| VC6 | SUS questionnaire | Mean score ≥ 70 |
| VC7 | Real projects | At least 2 real Node.js projects are scanned without a crash, and every category that did not run shows the reason |

## 5. Rules during a session

1. Start with: "We are testing the application, not you. You can stop at any time. Please say what you are thinking aloud."
2. Do not help. If a participant is stuck for 60 seconds, give one hint and record the outcome as `assisted`.
3. Time starts at "start" and stops when the participant says "done".
4. Do not write down names. Ask for separate permission before recording the screen.

Outcomes:

| Outcome | Meaning |
|---|---|
| `success` | Reached the success criterion without help within the time limit |
| `assisted` | Reached it after the one hint |
| `failed` | Did not reach it, gave a wrong answer or passed the time limit |
| `skipped` | The task was not attempted |

## 6. Form (one copy per participant)

```
Code: P__   Version: v1 / v2   Role: __________   Experience: ______   Used a scanner before: y / n
Consent: "Task times, outcomes and comments will be used anonymously in a course report." Accepted [ ]

     Time (s)    Outcome: success/assisted/failed/skipped   Errors   Ease (1 very hard – 7 very easy)
T1   ______      ______________                             ___      ___
T2   ______      ______________                             ___      ___
T3   ______      ______________                             ___      ___
T4   ______      ______________                             ___      ___
T5   ______      ______________                             ___      ___

SUS (1 strongly disagree – 5 strongly agree): 1_ 2_ 3_ 4_ 5_ 6_ 7_ 8_ 9_ 10_
Easiest: ____________   Hardest: ____________   Missing: ____________
Notes:
```

The questionnaire is the published Turkish version of the System Usability Scale (SUS-TR): Demirkol and Şeneler (2018), pp. 252–253, Appendix Table A.2, <https://dergipark.org.tr/download/article-file/570831>.

## 7. Analysis

- Results are entered in `docs/validation/data/sessions.csv` and `docs/validation/data/tasks.csv`. Only sessions that really took place are entered.
- `python scripts/validation_report.py` checks the data and writes `docs/validation/RESULTS.md`.
- The success rate is the number of `success` outcomes divided by all attempts. `assisted` and `failed` count as attempts, `skipped` does not.
- The median time uses only `success` outcomes.
- SUS score: odd items count as answer − 1, even items as 5 − answer, and the sum is multiplied by 2.5.
- VC7 is checked by hand and described in the validation report.
- Criteria that are not met are reported as not met. Changes made after testing are listed separately.
