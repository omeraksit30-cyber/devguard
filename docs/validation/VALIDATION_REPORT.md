# DevGuard Validation Report

> **Draft for version 0.2.0.** No user session has been entered yet. "No data yet" marks every place that waits for a real result.

## 1. Question

Can developers who are not security specialists reach their goals with DevGuard?

The tests and audits in [docs/audit/](../audit/) ask whether DevGuard works as specified (verification). This report asks whether it helps the people it was made for (validation).

## 2. Method

- **Protocol:** tasks, success criteria and targets are in [protocol.md](protocol.md). They were committed in `b6476e7` (2026-12-16 18:28:35 +0300), before any session, and have not changed since.
- **Participants:** developers outside the project team, 3–5 planned for v2. Number, roles and experience: No data yet.
- **Session:** five tasks on a prepared, isolated copy (`scripts/study_setup.py`), thinking aloud, one hint at most, then the SUS questionnaire (SUS-TR).
- **Tested commits:** No data yet.
- **Rehearsal before the sessions:** one run simulated by an AI (P98). It is not a participant and is not counted in any result. It led to four small fixes: a marked row looks done while Undo is shown, the numbers of findings agree when some are false alarms, dates are always in English, and Compare opens the first list that is not empty.
- **Analysis:** `scripts/validation_report.py` checks the entered data and writes `docs/validation/RESULTS.md`. Raw session files stay out of the public repository.

## 3. Results of the user test (v2)

| ID | Task or measure | Target | Result | Met? |
|----|-----------------|--------|--------|------|
| VC1 | T1 Add and scan a project | ≥ 80% unaided, median ≤ 3:00 | No data yet | No data yet |
| VC2 | T2 Find the first fix | ≥ 80% unaided, median ≤ 2:00 | No data yet | No data yet |
| VC3 | T3 Dismiss two false alarms | ≥ 80% unaided, median ≤ 1:30 | No data yet | No data yet |
| VC4 | T4 Judge whether a fix worked | ≥ 80% unaided, median ≤ 3:00 | No data yet | No data yet |
| VC5 | T5 Interpret an incomplete scan | all unaided and correct | No data yet | No data yet |
| VC6 | SUS score | mean ≥ 70 | No data yet | No data yet |
| VC7 | Real Node.js projects | at least 2 scanned without a crash, reasons shown | No data yet | No data yet |

Criteria that are not met will be listed here as not met.

## 4. What we learned

| Problem seen | How many people | Change made | Commit |
|--------------|-----------------|-------------|--------|
| No data yet | No data yet | No data yet | No data yet |

Changes made after testing were not seen by the participants.

## 5. Interface changes measured on the application (not a user test)

These figures are counted on the running application, for the old interface (`v1-baseline`, commit `dd40471`) and the new one, with the same sample project. They describe the interface. They do not show that people are faster or make fewer mistakes.

| What is counted | v1 | v2 |
|-----------------|----|----|
| Configuration file edits before a new folder can be scanned | 1 | 0 |
| Server restarts before a new folder can be scanned | 1 | 0 |
| Entries listed on the result page when it opens | 49 | 7 |
| Height of that page at 1280x800 | 4224 px | 1477 px |
| Ready-to-copy update command on that page | no | yes |
| Clicks to mark the two `.env.example` findings as false alarms | 10 | 1 |
| Extra clicks after the second scan to see how many findings were resolved | 2 | 0 |

- **Measured commit (v2):** `610b21a`
- **Date:** 2026-12-16
- **Method:** headless Chrome on Linux, 1280x800, with a copy of `fixtures/vulnerable-app`. The dependency results were replayed from a recorded Trivy report. The configuration edit and the restart are taken from the v1 README.

## 6. Traceability

| User need | Feature | Task | Criterion | Result |
|-----------|---------|------|-----------|--------|
| Scan my own project easily | Add project | T1 | VC1 | No data yet |
| Know what to do first | Fix list | T2 | VC2 | No data yet |
| Sort out false alarms | Marking in one click, Undo | T3 | VC3 | No data yet |
| See that my fix worked | Scan again, "Since scan" line | T4 | VC4 | No data yet |
| Not mistake a missing result for a clean one | Headline that names what was not checked | T5 | VC5 | No data yet |

## 7. Real projects

| Project | What was scanned | What happened |
|---------|------------------|---------------|
| No data yet | No data yet | No data yet |

No secret values are written in this report.

## 8. Limitations

- **No user test of v1.** The protocol planned 1–2 participants for the old interface. These sessions will not be carried out. There is therefore no before/after comparison based on users, and this report does not claim that people do better with v2 than with v1. Section 5 compares the two interfaces, not their users.
- The sample is small, so results will describe the observed sessions and not developers in general.
- Times are taken by hand by a moderator from the project team.
- The sample project was made for the test, with fake secrets and known problems.

## 9. Conclusion and future work

No data yet. Conclusions will be written only from sessions that took place.
