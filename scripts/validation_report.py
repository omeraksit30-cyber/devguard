"""Compute usability results from docs/validation/data/*.csv and write docs/validation/RESULTS.md.

Only what is in the CSV files is reported. Missing data is shown as "No data yet".
"""

from __future__ import annotations

import csv
import re
import sys
from pathlib import Path
from statistics import mean, median

BASE = Path(__file__).resolve().parent.parent / "docs" / "validation"
VERSIONS = ("v1", "v2")
OUTCOMES = ("success", "assisted", "failed", "skipped")
TASKS = {"T1": "Add and scan a project", "T2": "Find the first fix", "T3": "Dismiss two false alarms",
         "T4": "Judge whether a fix worked", "T5": "Interpret an incomplete scan"}
# Fixed before testing: (criterion, task, minimum unaided success rate, maximum median seconds)
CRITERIA = (("VC1", "T1", 0.8, 180), ("VC2", "T2", 0.8, 120), ("VC3", "T3", 0.8, 90),
            ("VC4", "T4", 0.8, 180), ("VC5", "T5", 1.0, None))
SUS_TARGET = 70
NO_DATA = "No data yet"


class DataError(ValueError):
    pass


def sus_score(answers: list[int]) -> float:
    """Odd items: answer - 1. Even items: 5 - answer. Sum x 2.5."""
    if len(answers) != 10 or any(a not in range(1, 6) for a in answers):
        raise DataError("SUS needs ten answers from 1 to 5")
    return sum(a - 1 if i % 2 == 0 else 5 - a for i, a in enumerate(answers)) * 2.5


def read(path: Path) -> list[dict[str, str]]:
    if not path.exists():
        return []
    with open(path, newline="", encoding="utf-8-sig") as fh:
        sample = fh.readline()
        fh.seek(0)
        rows = csv.DictReader(fh, delimiter=";" if sample.count(";") > sample.count(",") else ",")
        return [{(k or "").strip(): (v or "").strip() for k, v in r.items() if isinstance(v, str) or v is None}
                for r in rows if any(isinstance(v, str) and v.strip() for v in r.values())]


def number(raw: str, where: str, low: int, high: int) -> int | None:
    if raw == "":
        return None
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise DataError(f"{where}: '{raw}' must be a whole number from {low} to {high}")
    return int(raw)


def load(base: Path) -> tuple[dict[str, dict], list[dict]]:
    people: dict[str, dict] = {}
    for r in read(base / "data" / "sessions.csv"):
        code = r["participant"]
        if not re.fullmatch(r"P\d{2}", code) or code in people:
            raise DataError(f"sessions.csv: '{code}' must be a unique code such as P01")
        if r["version"] not in VERSIONS:
            raise DataError(f"sessions.csv {code}: version must be v1 or v2")
        answers = [number(r[f"q{i}"], f"sessions.csv {code} q{i}", 1, 5) for i in range(1, 11)]
        if any(a is None for a in answers) and any(a is not None for a in answers):
            raise DataError(f"sessions.csv {code}: fill all ten SUS answers or none")
        people[code] = {**r, "sus": None if answers[0] is None else sus_score(answers)}
    tasks, seen = [], set()
    for r in read(base / "data" / "tasks.csv"):
        code, task = r["participant"], r["task"]
        where = f"tasks.csv {code} {task}"
        if code not in people or task not in TASKS or (code, task) in seen:
            raise DataError(f"{where}: unknown participant, unknown task or duplicate row")
        if r["outcome"] not in OUTCOMES:
            raise DataError(f"{where}: outcome must be one of {', '.join(OUTCOMES)}")
        seen.add((code, task))
        row = {"participant": code, "task": task, "version": people[code]["version"], "outcome": r["outcome"],
               "seconds": number(r["seconds"], where, 1, 3600), "errors": number(r["errors"], where, 0, 99),
               "ease": number(r["ease"], where, 1, 7)}
        if row["outcome"] == "success" and row["seconds"] is None:
            raise DataError(f"{where}: a successful task needs its time in seconds")
        tasks.append(row)
    return people, tasks


def task_stats(tasks: list[dict], version: str, task: str) -> dict | None:
    rows = [t for t in tasks if t["version"] == version and t["task"] == task and t["outcome"] != "skipped"]
    if not rows:
        return None
    wins = [t["seconds"] for t in rows if t["outcome"] == "success"]
    known = lambda key: [t[key] for t in rows if t[key] is not None]
    return {"n": len(rows), "ok": len(wins), "assisted": sum(t["outcome"] == "assisted" for t in rows),
            "median": median(wins) if wins else None,
            "errors": mean(known("errors")) if known("errors") else None,
            "ease": mean(known("ease")) if known("ease") else None}


def clock(seconds: float | None) -> str:
    return "—" if seconds is None else f"{int(seconds) // 60}:{int(seconds) % 60:02d}"


def short(s: dict | None) -> str:
    return NO_DATA if s is None else f"{s['ok']} of {s['n']}, {clock(s['median'])}"


def verdict(s: dict | None, rate: float, limit: int | None) -> str:
    if s is None:
        return NO_DATA
    ok = s["ok"] / s["n"] >= rate and (limit is None or (s["median"] is not None and s["median"] <= limit))
    return "Met" if ok else "**Not met**"


def render(people: dict[str, dict], tasks: list[dict]) -> str:
    stats = {(v, t): task_stats(tasks, v, t) for v in VERSIONS for t in TASKS}
    count = {v: sum(p["version"] == v for p in people.values()) for v in VERSIONS}
    sus = {v: [p["sus"] for p in people.values() if p["version"] == v and p["sus"] is not None] for v in VERSIONS}
    sus_text = {v: f"{mean(s):.1f} (n={len(s)}, {min(s):g}–{max(s):g})" if s else NO_DATA for v, s in sus.items()}
    out = ["# Validation results", "", "Generated by `scripts/validation_report.py` from `docs/validation/data/`. "
           "Do not edit by hand.", "", f"Participants: v1 = {count['v1']}, v2 = {count['v2']}.", "",
           "## Acceptance criteria", "", "| ID | Criterion | Target (v2) | v1 | v2 | Result (v2) |", "|---|---|---|---|---|---|"]
    for cid, task, rate, limit in CRITERIA:
        target = ("all" if rate == 1 else f"≥ {rate:.0%}") + " unaided" + (f", median ≤ {clock(limit)}" if limit else "")
        out.append(f"| {cid} | {task} {TASKS[task]} | {target} | {short(stats['v1', task])} | {short(stats['v2', task])} "
                   f"| {verdict(stats['v2', task], rate, limit)} |")
    result = NO_DATA if not sus["v2"] else "Met" if mean(sus["v2"]) >= SUS_TARGET else "**Not met**"
    out += [f"| VC6 | SUS score | mean ≥ {SUS_TARGET} | {sus_text['v1']} | {sus_text['v2']} | {result} |", "",
            "Cells show unaided successes and their median time (min:s).", "", "## Task details", "",
            "| Task | Version | Unaided | With help | Median time | Mean errors | Mean ease (1–7) |", "|---|---|---|---|---|---|---|"]
    for (v, t), s in sorted(stats.items(), key=lambda x: (x[0][1], x[0][0])):
        if s:
            num = lambda x: "—" if x is None else f"{x:.1f}"
            out.append(f"| {t} {TASKS[t]} | {v} | {s['ok']} of {s['n']} | {s['assisted']} | {clock(s['median'])} "
                       f"| {num(s['errors'])} | {num(s['ease'])} |")
    if not tasks:
        out.append(f"| {NO_DATA} | | | | | | |")
    out += ["", "The sample is small. These results describe the observed sessions and do not prove general usability.", ""]
    return "\n".join(out)


def main() -> int:
    try:
        people, tasks = load(BASE)
    except (DataError, KeyError) as exc:
        print(f"Cannot build the report: {exc}", file=sys.stderr)
        return 1
    (BASE / "RESULTS.md").write_text(render(people, tasks), encoding="utf-8")
    print(f"Wrote {BASE / 'RESULTS.md'} from {len(people)} session(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
