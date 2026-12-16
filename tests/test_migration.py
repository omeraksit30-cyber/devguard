"""A database made by version 0.1.0 keeps working, with every row unchanged."""

import sqlite3

from devguard import db

TABLES = ("scans", "scanner_runs", "findings", "triage", "evaluation_runs")


def old_database(path):
    """The 0.1.0 schema: no projects table, no findings.direct_parent."""
    conn = sqlite3.connect(path)
    conn.executescript(db.SCHEMA.split("CREATE TABLE IF NOT EXISTS projects")[0].replace("  direct_parent TEXT,\n", ""))
    conn.execute("INSERT INTO scans VALUES (7, '/srv/app', 'old', 'completed', 'a', 'b', 'c', 5, 10)")
    conn.execute("INSERT INTO scanner_runs (scan_id, scanner, category, status, findings_count) "
                 "VALUES (7, 'trivy-dependency', 'dependency', 'success', 1)")
    conn.execute("INSERT INTO findings (scan_id, scanner, category, rule_or_vulnerability_id, title, severity, "
                 "affected_target, description, remediation, fingerprint, first_seen) VALUES "
                 "(7, 'trivy-dependency', 'dependency', 'CVE-1', 't', 'critical', 'x@1', 'd', 'r', 'f', 'b')")
    conn.execute("INSERT INTO triage VALUES ('/srv/app', 'f', 'acknowledged', 'note', 'b')")
    conn.execute("INSERT INTO evaluation_runs VALUES (1, 'a', 'passed', 7, NULL, '{}')")
    conn.commit()
    return conn


def rows(conn):
    out = {}
    for t in TABLES:
        cur = conn.execute(f"SELECT * FROM {t} ORDER BY 1")
        names = [c[0] for c in cur.description]
        out[t] = [{k: v for k, v in zip(names, r) if k != "direct_parent"} for r in cur]
    return out


def test_old_database_is_upgraded_in_place(tmp_path):
    path = tmp_path / "old.db"
    conn = old_database(path)
    assert "direct_parent" not in {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
    before = rows(conn)
    conn.close()
    for _ in range(2):      # the second start changes nothing
        db.init_db(path)
        conn = db.connect(path)
        assert "direct_parent" in {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        assert conn.execute("SELECT COUNT(*) FROM projects").fetchone()[0] == 0
        assert rows(conn) == before
        assert db.load_findings(conn, db.get_scan(conn, 7))[0]["triage_status"] == "acknowledged"
        conn.close()
