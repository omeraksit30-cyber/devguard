# DevGuard Validation Report

> **Version 0.2.0, state of 18 December 2026.** The planned user test is not complete. People tried DevGuard in informal trials, but these did not follow the protocol, so VC1 to VC6 are marked "Not evaluated".

**Project:** https://github.com/omeraksit30-cyber/devguard (branch `main`). SEN4931 Special Topics in Software Engineering I, Bahçeşehir University. Team: Ömer Akşit, Muhammed Ali Zorluer, Emre Can Sevinç, Kağan Serbest.

## 0. How to try DevGuard

DevGuard runs on your own computer (macOS or Windows) and opens in the browser. It needs Python 3.11 or newer, Trivy and Gitleaks.

```bash
git clone https://github.com/omeraksit30-cyber/devguard.git
cd devguard
brew install trivy gitleaks                 # Windows: see the README
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m devguard                          # then open http://127.0.0.1:8000
```

1. Choose **Add project** and paste the full path of `fixtures/vulnerable-app` inside the cloned folder. This sample project has known problems and fake secrets.
2. Read the three boxes and the **Start here** card.
3. Open **Evaluation** and choose **Run evaluation** to repeat the technical checks (verification).

The first scan is slower, because Trivy downloads its vulnerability database. More detail is in the [README](https://github.com/omeraksit30-cyber/devguard#setup).

## 1. Question

Can developers who are not security specialists reach their goals with DevGuard?

The tests and audits in [docs/audit/](../audit/) ask whether DevGuard works as specified (verification). This report asks whether it helps the people it was made for (validation).

## 2. Method

- **Protocol:** tasks, success criteria and targets are in [protocol.md](protocol.md). They were committed in `b6476e7` (2026-12-16 18:28:35 +0300), before any session, and have not changed since.
- **Planned session:** five tasks on a prepared, isolated copy for each participant (`scripts/study_setup.py`), thinking aloud, one hint at most, then the SUS questionnaire (SUS-TR).
- **Planned participants:** 3–5 developers outside the project team for v2.
- **What took place, in this order:**

| When | What | Version | Counted for VC1–VC6? |
|------|------|---------|----------------------|
| 16 December | Rehearsal simulated by an AI (P98) | `610b21a` code | No, it is not a person |
| 16 December, evening | Pilot with one person (P97) | `a5d4431` and the version before it | No, the interface changed afterwards |
| 17 December, morning | Informal trials by three students outside the team (P96) | `37dda56` | No, see section 3 |
| 17–18 December | Three more informal trials, notes on paper forms | `37dda56` | No, see section 3 |

- **Analysis:** `scripts/validation_report.py` checks entered sessions and writes `docs/validation/RESULTS.md`. No session was entered.

## 3. Results of the user test (v2)

| ID | Task or measure | Target | Result | Met? |
|----|-----------------|--------|--------|------|
| VC1 | T1 Add and scan a project | ≥ 80% unaided, median ≤ 3:00 | Not evaluated | Not evaluated |
| VC2 | T2 Find the first fix | ≥ 80% unaided, median ≤ 2:00 | Not evaluated | Not evaluated |
| VC3 | T3 Dismiss two false alarms | ≥ 80% unaided, median ≤ 1:30 | Not evaluated | Not evaluated |
| VC4 | T4 Judge whether a fix worked | ≥ 80% unaided, median ≤ 3:00 | Not evaluated | Not evaluated |
| VC5 | T5 Interpret an incomplete scan | all unaided and correct | Not evaluated | Not evaluated |
| VC6 | SUS score | mean ≥ 70 | Not evaluated | Not evaluated |
| VC7 | Real Node.js projects | at least 2 scanned without a crash, reasons shown | 2 scanned, reasons shown (section 7) | Met |

**Why the informal trials are not counted.** The moderator noted times and outcomes by hand. We compared the notes with DevGuard's own records and found differences:

- The three students shared one environment, instead of one new copy each.
- The sample project `shop-api` was not scanned. Its parent folder was.
- The update that T4 asks about was never applied, so there was no fix to judge.
- No false alarm mark is stored for T3.
- The SUS questionnaire was not filled in.

The three later trials have the same problems: no separate copy was prepared for them, one form code was used twice, and the moderator's computer holds no scans that match them. The SUS questionnaire was again not filled in.

We therefore report no success rate, time or score from any trial. We use only the comments in section 4, as the moderator wrote them down.

## 4. What we learned

| Observation | Source | Change made | Commit |
|-------------|--------|-------------|--------|
| The result page was hard to understand, and it was not clear what a second scan had changed | Pilot, 1 person | Three area boxes, a "Start here" card, and a clear message after a second scan | `37dda56` |
| Numbers did not agree when some findings were false alarms; a marked row did not look done; dates followed the browser language; Compare opened an empty list | AI rehearsal, confirmed by us in the application | All four fixed | `a5d4431` |
| Finding the right project folder was the hardest part | Trials, 3 of 6 forms; also seen in the pilot | Not changed yet | – |
| The suggested `npm install` command was run in a folder that was not the project | Files left in the trial environment | Not changed yet. Planned: show the project folder next to the command | – |
| Wishes: a simpler interface (2 forms), better performance (2), more automation (1), a short banner that explains how to use it (1) | Trials, 6 forms | Not changed yet | – |
| Finding the first fix (T2) was the easiest task | Trials, 4 of 6 forms | – | – |
| Hardest task named once each: the incomplete scan (T5), finding the first fix (T2); one form named none | Trials, 6 forms | Not changed yet | – |

**About the test itself:** T5 can be spoiled by pressing "Scan again" on the prepared project, because the missing check then runs. This happened in the pilot. A later test should use a project that cannot be scanned again.

## 5. Interface changes measured on the application (not a user test)

These figures are counted on the running application, for the old interface (`v1-baseline`, commit `dd40471`) and the new one, with the same sample project. They describe the interface. They do not show that people are faster or make fewer mistakes.

| What is counted | v1 | v2 |
|-----------------|----|----|
| Configuration file edits before a new folder can be scanned | 1 | 0 |
| Server restarts before a new folder can be scanned | 1 | 0 |
| Entries listed on the result page when it opens | 49 | 7 |
| Height of that page at 1280x800 | 4224 px | 1847 px |
| Ready-to-copy update command on that page | no | yes |
| Clicks to mark the two `.env.example` findings as false alarms | 10 | 1 |
| Extra clicks after the second scan to see how many findings were resolved | 2 | 0 |

- **Measured commits:** v1 `dd40471` on 2026-12-16, v2 `37dda56` on 2026-12-17
- **Method:** headless Chrome on Linux, 1280x800, with a copy of `fixtures/vulnerable-app`. The dependency results were replayed from a recorded Trivy report. The configuration edit and the restart are taken from the v1 README.

## 6. Traceability

| User need | Feature | Task | Criterion | Result |
|-----------|---------|------|-----------|--------|
| Scan my own project easily | Add project | T1 | VC1 | Not evaluated |
| Know what to do first | "Start here" card, fix list | T2 | VC2 | Not evaluated |
| Sort out false alarms | Marking in one click, Undo | T3 | VC3 | Not evaluated |
| See that my fix worked | Scan again, message about what changed | T4 | VC4 | Not evaluated |
| Not mistake a missing result for a clean one | "Not checked" box with the reason | T5 | VC5 | Not evaluated |

## 7. Real projects

Two projects that were not made for DevGuard were scanned on macOS on 2026-12-16 with commit `610b21a`.

| Project | Result | What happened |
|---------|--------|---------------|
| Career Platform | 30 findings, grouped into 4 fixes; risk 113; 1.2 s | No crash. One update of Next.js closes 26 findings, and DevGuard warned that it is a new major version |
| Timber Tides | 3 findings, grouped into 2 fixes; risk 15; 3.5 s | No crash. Configuration was not checked, and the page gave the reason: no Dockerfile or YAML file |

They also showed two weak points:

- Career Platform has a Python backend. DevGuard did not check its packages and did not say so.
- The advice for passwords in a file does not fit a `.env` file, which is the right place for such values.

No secret values are written in this report.

## 8. Limitations

- **The planned user test was not completed.** The targets VC1 to VC6 are neither met nor missed.
- **No user test of v1.** There is no before/after comparison based on users, and this report does not claim that people do better with v2 than with v1. Section 5 compares the two interfaces, not their users.
- The comments in section 4 come from very few people and were written down by a moderator from the project team. They could not be checked against the application's records.
- The role and experience of the pilot person were not recorded.
- The sample project was made for the test, with fake secrets and known problems.

## 9. Conclusion and future work

The interface now needs fewer steps, and two real projects were scanned without a crash. Whether developers reach their goals with it is still open, because the planned user test was not completed.

Next steps:

1. Run the protocol as written, with one new copy for each participant.
2. Make it easier to choose the project folder, and show that folder next to each command.
3. Say clearly when a package type, such as Python, is not checked.
4. Give separate advice for `.env` files.
