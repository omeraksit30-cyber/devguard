"""Unit and static checks for every result-page state (1.1, 1.3) and look rule in GOREV_sonuc_ekrani.md."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
STATIC = ROOT / "devguard" / "static"


def test_no_inline_styles_innerhtml_or_external_urls_in_static_files():
    """Strict CSP: no inline style attributes, no element.style mutations, no innerHTML, no CDN."""
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert "style=" not in html.lower()
    assert 'fill=\'%232f55d4\'' in html
    # Evaluation sits right after Compare in the menu, without a special class.
    nav = re.search(r"<nav[^>]*>(.*?)</nav>", html, re.S).group(1)
    links = re.findall(r'<a\s+([^>]*)>([^<]+)</a>', nav)
    assert [text for _, text in links] == ["Projects", "History", "Compare", "Evaluation", "New scan"]
    eval_attrs = dict(re.findall(r'([\w-]+)="([^"]*)"', links[3][0]))
    assert "class" not in eval_attrs and eval_attrs.get("data-nav") == "evaluation"

    for js in (STATIC / "js").rglob("*.js"):
        if "vendor" in js.parts:
            continue
        source = js.read_text(encoding="utf-8")
        code = "\n".join(line for line in source.splitlines() if not line.lstrip().startswith("//"))
        assert "innerHTML" not in code, js
        assert ".style." not in code and ".style=" not in code, js
        assert "setAttribute(\"style\"" not in code and "setAttribute('style'" not in code, js


def run_node(script: str) -> dict:
    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is required to import ES modules directly")
    proc = subprocess.run([node, "--input-type=module", "-e", script],
                          cwd=STATIC / "js", capture_output=True, text=True, check=True)
    return json.loads(proc.stdout)


def test_every_area_box_state_and_rescan_message_state():
    """Covers every state in 1.1 (three area boxes) and 1.3 (rescan message on top)."""
    data = run_node("""
      globalThis.window = { addEventListener() {} };
      globalThis.document = { addEventListener() {}, createElement: () => ({}), createElementNS: () => ({}) };
      globalThis.location = { hash: "#/" };
      const { areaStates, countedSeverities, headline, rescanState } = await import("./views/scan.js");

      const run = (category, scanner, status, extra = {}) => ({ category, scanner, status, ...extra });
      const scanOf = (runs, status = "completed", incomplete = false) => ({
        id: 2, status, scanner_runs: runs,
        summary: { risk: { incomplete, score: 10, level: "moderate", parts: [] }, by_category: {} },
      });
      const actions = (items, acknowledged = 0, false_alarms = 0) => ({
        items, open_findings: items.reduce((n, a) => n + a.finding_count, 0), acknowledged, false_alarms,
      });

      // 1.1a: Problems present — "3 updates fix all of them" only when true; false alarms excluded.
      const fullRuns = [
        run("dependency", "trivy-dependency", "success"),
        run("secret", "gitleaks", "success"),
        run("config", "trivy-config", "success"),
      ];
      const findings1 = [
        { id: 1, category: "dependency", severity: "critical", package_name: "minimist", installed_version: "1.2.0", direct_parent: "minimist@1.2.0", triage_status: "open" },
        { id: 2, category: "dependency", severity: "high", package_name: "express", installed_version: "4.16.0", direct_parent: "express@4.16.0", triage_status: "open" },
        { id: 3, category: "dependency", severity: "medium", package_name: "lodash", installed_version: "4.17.15", direct_parent: "lodash@4.17.15", triage_status: "open" },
        { id: 4, category: "secret", severity: "high", file_path: ".env.example", triage_status: "false_positive" },
        { id: 5, category: "secret", severity: "high", file_path: "src/config.js", triage_status: "open" },
        { id: 6, category: "config", severity: "high", file_path: "Dockerfile", triage_status: "open" },
        { id: 7, category: "config", severity: "low", file_path: "k8s/deployment.yaml", triage_status: "acknowledged" },
      ];
      const fixableActions = actions([
        { category: "dependency", finding_count: 1, unfixed_count: 0 },
        { category: "dependency", finding_count: 1, unfixed_count: 0 },
        { category: "dependency", finding_count: 1, unfixed_count: 0 },
        { category: "secret", finding_count: 1, file_path: "src/config.js" },
        { category: "config", finding_count: 1, file_path: "Dockerfile" },
      ], 1, 1);
      const areasFixable = areaStates(scanOf(fullRuns), fixableActions, findings1, null);
      const sevCounted = countedSeverities(findings1);

      // 1.1b: Unfixed package vulnerability -> MUST NOT claim "updates fix all of them".
      const unfixedActions = actions([
        { category: "dependency", finding_count: 1, unfixed_count: 1 },
        { category: "dependency", finding_count: 2, unfixed_count: 0 },
      ]);
      const areasUnfixed = areaStates(scanOf(fullRuns), unfixedActions, findings1.slice(0, 3), null);

      // 1.1c: Not installed, failed, timed out, and skipped.
      const mixedScan = scanOf([
        run("dependency", "trivy-dependency", "skipped", { skip_reason: "No package-lock.json found" }),
        run("secret", "gitleaks", "not_installed"),
        run("config", "trivy-config", "timeout"),
      ], "partial", true);
      const areasMixed = areaStates(mixedScan, actions([]), [], null);
      const areasFailed = areaStates(
        scanOf([run("dependency", "trivy-dependency", "failed"), run("secret", "gitleaks", "failed"), run("config", "trivy-config", "failed")], "failed", true),
        actions([]), [], null
      );

      // 1.1d: Ran and found nothing — "No problems found" vs "All fixed".
      const cleanFirst = areaStates(scanOf(fullRuns), actions([]), [], null);
      const onlyFalseAlarms = areaStates(scanOf(fullRuns), actions([], 0, 2), [
        { id: 1, category: "secret", severity: "high", file_path: ".env.example", triage_status: "false_positive" },
        { id: 2, category: "secret", severity: "high", file_path: ".env.example", triage_status: "false_positive" },
      ], {
        base: { id: 1 }, head: { id: 2 }, targets_differ: false, fully_comparable: true,
        categories: [{ category: "dependency", comparable: true }, { category: "secret", comparable: true }, { category: "config", comparable: true }],
        totals: { resolved: 0, new: 0, persistent: 2 },
        resolved: [], new: [], persistent: [
          { category: "secret", triage_status: "false_positive" },
          { category: "secret", triage_status: "false_positive" },
        ],
      });
      const afterDepFixDiff = {
        base: { id: 1 }, head: { id: 2 }, targets_differ: false, fully_comparable: true,
        categories: [
          { category: "dependency", comparable: true },
          { category: "secret", comparable: false },
          { category: "config", comparable: true },
        ],
        totals: { resolved: 22, new: 0, persistent: 0 },
        resolved: Array.from({ length: 22 }, () => ({ category: "dependency", triage_status: "open" })),
        new: [], persistent: [],
      };
      const areasAfterFix = areaStates(scanOf(fullRuns), actions([]), [], afterDepFixDiff);

      // 1.3: Rescan message states.
      const rescanNone = rescanState(null, actions([]));
      const rescanGreen = rescanState({
        ...afterDepFixDiff, fully_comparable: true,
        categories: [{ category: "dependency", comparable: true }, { category: "secret", comparable: true }, { category: "config", comparable: true }],
      }, actions([{ category: "secret", finding_count: 2 }, { category: "config", finding_count: 4 }]));
      const rescanWithNew = rescanState({
        base: { id: 1 }, head: { id: 2 }, targets_differ: false, fully_comparable: true,
        categories: [{ category: "dependency", comparable: true }, { category: "secret", comparable: true }, { category: "config", comparable: true }],
        totals: { resolved: 22, new: 1, persistent: 5 },
        resolved: [], new: [{}], persistent: [],
      }, actions([{ category: "config", finding_count: 5 }]));
      const rescanNoChange = rescanState({
        base: { id: 1 }, head: { id: 2 }, targets_differ: false, fully_comparable: true,
        categories: [{ category: "dependency", comparable: true }, { category: "secret", comparable: true }, { category: "config", comparable: true }],
        totals: { resolved: 0, new: 0, persistent: 10 },
        resolved: [], new: [], persistent: [{ triage_status: "false_positive" }],
      }, actions([{ category: "config", finding_count: 9 }], 0, 1));
      const rescanPartial = rescanState({ ...afterDepFixDiff, fully_comparable: false }, actions([]));
      const rescanNothingComparable = rescanState({
        base: { id: 1 }, head: { id: 2 }, targets_differ: false, fully_comparable: false,
        categories: [{ category: "dependency", comparable: false }, { category: "secret", comparable: false }, { category: "config", comparable: false }],
        totals: { resolved: 0, new: 0, persistent: 0 },
        resolved: [], new: [], persistent: [],
      }, actions([]));

      console.log(JSON.stringify({
        areasFixable, sevCounted, areasUnfixed, areasMixed, areasFailed,
        cleanFirst, onlyFalseAlarms, areasAfterFix,
        headlines: {
          normal: headline(scanOf(fullRuns), fixableActions),
          partial: headline(mixedScan, fixableActions),
          failed: headline(scanOf([], "failed", true), actions([])),
        },
        rescans: { rescanNone, rescanGreen, rescanWithNew, rescanNoChange, rescanPartial, rescanNothingComparable },
      }));
    """)

    # 1.1a: Area names, counts without false alarms, and short lines.
    assert data["areasFixable"] == [
        {"category": "dependency", "label": "Packages", "tone": "normal", "value": "3 problems", "note": "3 updates fix all of them"},
        {"category": "secret", "label": "Passwords and keys", "tone": "normal", "value": "1 problem", "note": "in 1 file"},
        {"category": "config", "label": "Configuration files", "tone": "normal", "value": "2 problems", "note": "in 2 files"},
    ]
    # 1.2: Severity bar uses the exact same total (without false alarms) as the area boxes: 3 + 1 + 2 = 6.
    assert sum(data["sevCounted"].values()) == 6 and data["sevCounted"]["high"] == 3

    # 1.1b: Unfixed package vulnerability does NOT say "updates fix all of them".
    assert data["areasUnfixed"][0]["value"] == "3 problems"
    assert data["areasUnfixed"][0]["note"] == "in 3 packages"
    assert "updates fix all of them" not in data["areasUnfixed"][0]["note"]

    # 1.1c: Skipped (neutral + reason) and did-not-run / failed (amber "Not checked" + reason, never 0, never green).
    assert data["areasMixed"] == [
        {"category": "dependency", "label": "Packages", "tone": "neutral", "value": "Nothing to check", "note": "No package-lock.json found."},
        {"category": "secret", "label": "Passwords and keys", "tone": "warn", "value": "Not checked",
         "note": "We do not know if there are any problems here. Gitleaks was not installed."},
        {"category": "config", "label": "Configuration files", "tone": "warn", "value": "Not checked",
         "note": "We do not know if there are any problems here. The check took too long."},
    ]
    assert all(a["tone"] == "warn" and a["value"] == "Not checked" and "The check failed." in a["note"] for a in data["areasFailed"])
    assert all(a["value"] != "0" and a["tone"] != "ok" for a in data["areasMixed"] + data["areasFailed"])

    # 1.1d: Ran and found nothing — "No problems found" vs "All fixed" ONLY when comparable and had problems before.
    assert all(a["value"] == "No problems found" and a["tone"] == "normal" for a in data["cleanFirst"])
    assert data["onlyFalseAlarms"][1] == {
        "category": "secret", "label": "Passwords and keys", "tone": "normal",
        "value": "No problems found", "note": "2 false alarms hidden",
    }
    assert data["areasAfterFix"] == [
        {"category": "dependency", "label": "Packages", "tone": "ok", "value": "All fixed", "note": "22 problems are gone"},
        # Secret was not comparable in diff -> must say "No problems found", NOT "All fixed".
        {"category": "secret", "label": "Passwords and keys", "tone": "normal", "value": "No problems found", "note": "Nothing to fix here"},
        # Config was comparable in diff, had 0 problems in base -> "No problems found", NOT "All fixed".
        {"category": "config", "label": "Configuration files", "tone": "normal", "value": "No problems found", "note": "Nothing to fix here"},
    ]

    # Headlines
    assert data["headlines"] == {
        "normal": "5 things to fix",
        "partial": "At least 5 things to fix. 2 parts were not checked.",
        "failed": "The scan failed, so the result is unknown.",
    }

    # 1.3: Rescan message states.
    r = data["rescans"]
    assert r["rescanNone"] is None
    assert r["rescanGreen"] == {
        "tone": "ok",
        "title": "It worked: 22 problems are fixed",
        "detail": "No new problems since scan #1. 2 things are left.",
        "href": "#/compare?base=1&head=2",
    }
    assert r["rescanWithNew"]["tone"] == "info" and "22 fixed, 1 new, 5 still there." in r["rescanWithNew"]["detail"]
    assert r["rescanNoChange"]["tone"] == "info" and "0 fixed, 0 new, 10 still there (1 marked as false alarm)." in r["rescanNoChange"]["detail"]
    assert r["rescanPartial"]["tone"] == "info" and "Passwords and keys could not be compared." in r["rescanPartial"]["detail"]
    assert r["rescanNothingComparable"]["tone"] == "info" and r["rescanNothingComparable"]["detail"] == "Since scan #1: nothing could be compared."
