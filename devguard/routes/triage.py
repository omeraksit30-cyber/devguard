from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends

from .. import db
from ..db import recompute_risk
from ..models import ApiError, BulkTriageUpdate, TriageUpdate
from . import get_conn, require_scan

router = APIRouter(prefix="/api")


@router.put("/findings/{finding_id}/triage")
def set_triage(finding_id: int, body: TriageUpdate, conn: sqlite3.Connection = Depends(get_conn)):
    f = db.get_finding(conn, finding_id)
    if f is None:
        raise ApiError(404, "finding_not_found", f"Finding {finding_id} does not exist.")
    scan = db.get_scan(conn, f["scan_id"])
    note = (body.note or "").strip() or None
    triage = db.set_triage(conn, scan["target_path"], f["fingerprint"], body.status, note)
    # Triage is keyed by (target, fingerprint). Per spec §8.2 only the latest scan of that target is
    # re-scored; older scans keep the score they finished with (see DECISIONS D27).
    latest = db.latest_scan_id_for_target(conn, scan["target_path"])
    score = recompute_risk(conn, latest) if latest is not None else None
    return {"finding_id": finding_id, "triage": triage, "latest_scan_id": latest, "risk_score": score}


@router.put("/scans/{scan_id}/triage")
def set_triage_many(scan_id: int, body: BulkTriageUpdate, conn: sqlite3.Connection = Depends(get_conn)):
    """Mark several findings of one scan at once. `previous` is what an undo has to send back."""
    scan = require_scan(conn, scan_id)
    previous = db.set_triage_many(conn, scan, body.finding_ids, body.status, (body.note or "").strip() or None,
                                  keep_note="note" not in body.model_fields_set)
    if previous is None:
        raise ApiError(400, "finding_not_in_scan", f"Some of these findings are not in scan #{scan_id}. Nothing was changed.")
    latest = db.latest_scan_id_for_target(conn, scan["target_path"])
    return {"updated": len(previous), "previous": previous,
            "risk_score": recompute_risk(conn, latest) if latest is not None else None}
