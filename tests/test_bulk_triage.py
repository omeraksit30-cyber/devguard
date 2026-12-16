"""PUT /api/scans/{id}/triage: many findings in one click, all or nothing, with the data needed to undo it."""

import pytest

from devguard.routes import triage as triage_route


def items(client, scan_id, **params):
    return client.get(f"/api/scans/{scan_id}/findings", params={"triage": "all", "limit": 2000, **params}).json()["items"]


def state(client, scan_id):
    return {f["id"]: (f["triage_status"], f["triage_note"]) for f in items(client, scan_id)}


def mark(client, scan_id, ids, status, **extra):
    return client.put(f"/api/scans/{scan_id}/triage", json={"finding_ids": ids, "status": status, **extra})


def risk(client, scan_id):
    return client.get(f"/api/scans/{scan_id}").json()["summary"]["risk"]["score"]


def test_marks_several_findings_and_returns_what_they_were(client, scan):
    s = scan()
    before, score = state(client, s["id"]), risk(client, s["id"])
    secrets = items(client, s["id"], category="secret")
    a, b = secrets[0]["id"], secrets[1]["id"]
    client.put(f"/api/findings/{b}/triage", json={"status": "acknowledged", "note": "old note"})

    r = mark(client, s["id"], [a, b], "false_positive")
    assert r.status_code == 200
    assert r.json() == {"updated": 2, "risk_score": score - 10, "previous": [
        {"finding_id": a, "status": "open", "note": None},
        {"finding_id": b, "status": "acknowledged", "note": "old note"}]}
    assert risk(client, s["id"]) == score - 10
    after = state(client, s["id"])
    assert after[a] == ("false_positive", None) and after[b] == ("false_positive", "old note")   # note not sent: kept
    assert {k: v for k, v in after.items() if k not in (a, b)} == {k: v for k, v in before.items() if k not in (a, b)}


def test_previous_restores_status_and_note(client, scan):
    s = scan()
    ids = [f["id"] for f in items(client, s["id"], category="secret")[:3]]
    mark(client, s["id"], ids[1:2], "acknowledged", note="rotate in January")
    mark(client, s["id"], ids[2:3], "open", note="ask Deniz")
    before, score = state(client, s["id"]), risk(client, s["id"])

    previous = mark(client, s["id"], ids, "false_positive", note="sample values").json()["previous"]
    assert {state(client, s["id"])[i] for i in ids} == {("false_positive", "sample values")}
    for p in previous:
        r = mark(client, s["id"], [p["finding_id"]], p["status"], note=p["note"])
    assert state(client, s["id"]) == before and r.json()["risk_score"] == risk(client, s["id"]) == score


@pytest.mark.parametrize("sent, stored", [({}, "keep me"), ({"note": None}, None), ({"note": "  "}, None), ({"note": " new "}, "new")])
def test_a_note_changes_only_when_it_is_sent(client, scan, sent, stored):
    s = scan()
    fid = items(client, s["id"])[0]["id"]
    mark(client, s["id"], [fid], "acknowledged", note="keep me")
    assert mark(client, s["id"], [fid], "open", **sent).status_code == 200
    assert state(client, s["id"])[fid] == ("open", stored)


def test_one_foreign_id_changes_nothing(client, scan):
    s, other = scan(), scan()
    good = [f["id"] for f in items(client, s["id"])[:2]]
    before, score = state(client, s["id"]), risk(client, other["id"])
    for foreign in (items(client, other["id"])[0]["id"], 999999):
        r = mark(client, s["id"], [*good, foreign], "false_positive", note="x")
        assert r.status_code == 400 and r.json()["error"] == "finding_not_in_scan"
        assert state(client, s["id"]) == before and risk(client, other["id"]) == score


def test_risk_is_calculated_once_and_only_for_the_latest_scan(client, scan, monkeypatch):
    old, new = scan(), scan()
    score, seen = risk(client, new["id"]), []
    real = triage_route.recompute_risk
    monkeypatch.setattr(triage_route, "recompute_risk", lambda conn, sid: seen.append(sid) or real(conn, sid))
    ids = [f["id"] for f in items(client, old["id"], category="secret")[:2]]
    assert mark(client, old["id"], ids, "false_positive").json()["risk_score"] == score - 10
    assert seen == [new["id"]]
    assert risk(client, new["id"]) == score - 10 and risk(client, old["id"]) == score      # D27


def test_the_same_id_twice_counts_once(client, scan):
    s = scan()
    fid = items(client, s["id"])[0]["id"]
    r = mark(client, s["id"], [fid, fid], "false_positive").json()
    assert r["updated"] == 1 and r["previous"] == [{"finding_id": fid, "status": "open", "note": None}]


def test_validation(client, scan):
    s = scan()
    fid = items(client, s["id"])[0]["id"]
    before = state(client, s["id"])
    assert mark(client, s["id"], [], "open").status_code == 422
    assert mark(client, s["id"], list(range(1, 502)), "open").status_code == 422
    assert mark(client, s["id"], list(range(900001, 900501)), "open").status_code == 400      # 500 is allowed
    assert mark(client, s["id"], [fid], "wontfix").status_code == 422
    assert mark(client, s["id"], [fid], "open", note="x" * 1001).status_code == 422
    assert mark(client, s["id"], [fid], "open", extra=1).status_code == 422
    assert mark(client, 999, [fid], "open").status_code == 404
    evil = client.put(f"/api/scans/{s['id']}/triage", json={"finding_ids": [fid], "status": "false_positive"},
                      headers={"Origin": "http://evil.test"})
    assert evil.status_code == 403 and state(client, s["id"]) == before


def test_people_read_the_same_words_everywhere_and_the_api_keeps_its_values(client, scan):
    s = scan()
    secret = items(client, s["id"], category="secret")[0]
    assert "false alarm" in secret["remediation"] and "false positive" not in secret["remediation"]
    others = [f["id"] for f in items(client, s["id"]) if f["id"] != secret["id"]]
    mark(client, s["id"], [secret["id"]], "false_positive")
    mark(client, s["id"], others[:1], "acknowledged")
    export = lambda kind: client.get(f"/api/scans/{s['id']}/export?format={kind}")
    for kind, cells in (("md", ("| False alarm |", "| Known, fix later |", "| Open |")),
                        ("html", ("<td>False alarm</td>", "<td>Known, fix later</td>", "<td>Open</td>"))):
        text = export(kind).text
        assert all(c in text for c in cells)
        assert "false_positive" not in text and "acknowledged" not in text
    assert {f["triage_status"] for f in export("json").json()["findings"]} == {"open", "acknowledged", "false_positive"}
