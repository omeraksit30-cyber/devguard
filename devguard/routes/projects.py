"""Projects: the folders a user works with, and the permission to scan them."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from .. import db
from ..config import PROJECT_ROOT, Settings
from ..engine.actions import build_actions
from ..models import INCOMPLETE_RUN_STATUSES, SEVERITY_ORDER, ApiError, ProjectCreate
from ..paths import PathNotFound, PathTooBroad, display_path, may_scan, root_folders, validate_project
from . import get_conn

router = APIRouter(prefix="/api/projects")
SAMPLES = PROJECT_ROOT / "fixtures"
LATEST_FIELDS = ("id", "label", "status", "created_at", "started_at", "finished_at", "elapsed_ms", "risk_score")


def _result(conn: sqlite3.Connection, scan: dict[str, Any] | None) -> dict[str, Any]:
    """What the latest scan says. Counts stay null while there is no finished result."""
    out: dict[str, Any] = {"latest_scan": None, "fix_count": None, "by_severity": None, "not_checked": []}
    if scan is None:
        return out
    runs = db.get_scanner_runs(conn, scan["id"])
    findings = db.load_findings(conn, scan)
    out["latest_scan"] = {**{k: scan[k] for k in LATEST_FIELDS},
                          "incomplete": scan["status"] in ("partial", "failed"), "findings_total": len(findings)}
    if scan["status"] in ("queued", "running"):
        return out
    still_open = [f for f in findings if f["triage_status"] == "open"]
    out["fix_count"] = len(build_actions(still_open))
    out["by_severity"] = {s: sum(f["severity"] == s for f in still_open) for s in SEVERITY_ORDER}
    out["not_checked"] = [{"category": r["category"], "scanner": r["scanner"], "status": r["status"],
                           "reason": r["skip_reason"] or r["error_message"]}
                          for r in runs if r["status"] in INCOMPLETE_RUN_STATUSES or r["status"] == "skipped"]
    return out


def _order(p: dict[str, Any]) -> tuple:
    """Most serious first; then results that are missing or incomplete; projects without open problems last."""
    counts = p["by_severity"] or dict.fromkeys(SEVERITY_ORDER, 0)
    scan = p["latest_scan"]
    unknown = 2 if scan is None else 0 if p["fix_count"] is None else 1 if scan["incomplete"] else 3
    return (0 if any(counts.values()) else 1, [-counts[s] for s in SEVERITY_ORDER], unknown, p["name"].lower(), p["path"])


def list_all(conn: sqlite3.Connection, settings: Settings) -> list[dict[str, Any]]:
    added = {p["path"]: p for p in db.list_projects(conn)}
    latest = db.latest_scans(conn)
    configured = {d for root in settings.allowed_roots for d in root_folders(root)}
    out = []
    for path in {*added, *configured, *latest}:
        project = added.get(path)
        source = ("sample" if Path(path).is_relative_to(SAMPLES) else "user" if project
                  else "config" if path in configured else "history")
        # Split on both separators: the database may have been made on another system.
        name = project["name"] if project else path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or path
        out.append({"id": project["id"] if project else None, "path": path, "display_path": display_path(path),
                    "name": name, "source": source,
                    "can_scan": may_scan(path, settings.allowed_roots, added), **_result(conn, latest.get(path))})
    return sorted(out, key=_order)


@router.get("")
def list_projects(request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    return {"items": list_all(conn, request.app.state.settings)}


@router.post("", status_code=201)
def add_project(body: ProjectCreate, request: Request, conn: sqlite3.Connection = Depends(get_conn)):
    try:
        folder = validate_project(body.path)
    except PathNotFound as exc:
        raise ApiError(400, "path_not_found", str(exc)) from None
    except PathTooBroad as exc:
        raise ApiError(400, "path_too_broad", str(exc)) from None
    # The same folder typed with other capitals (macOS, Windows) is the same project.
    known = next((p["path"] for p in db.list_projects(conn) if _same_folder(p["path"], folder)), None)
    path = known or str(folder)
    created = known is None and db.add_project(conn, path, (body.name or "").strip() or folder.name)
    item = next(p for p in list_all(conn, request.app.state.settings) if p["path"] == path)
    return JSONResponse(item, status_code=201 if created else 200)


def _same_folder(stored: str, folder: Path) -> bool:
    try:
        return not Path(stored).is_symlink() and folder.samefile(stored)
    except OSError:
        return False


@router.delete("/{project_id}")
def delete_project(project_id: int, conn: sqlite3.Connection = Depends(get_conn)):
    """Removes the project from the list and with it the permission to scan; its scans are kept."""
    if not db.delete_project(conn, project_id):
        raise ApiError(404, "project_not_found", f"Project {project_id} does not exist.")
    return {"deleted": project_id}
