from __future__ import annotations

import os

from fastapi import APIRouter, Request

from .. import runner
from ..paths import root_folders

router = APIRouter(prefix="/api")
WINGET_ID = {"trivy": "AquaSecurity.Trivy", "gitleaks": "Gitleaks.Gitleaks"}


@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/system/tools")
def tools(request: Request):
    s = request.app.state.settings
    out = []
    for name, configured, version_args in (("trivy", s.trivy, ["--version"]),
                                           ("gitleaks", s.gitleaks, ["version"])):
        path = runner.find_binary(configured)
        out.append({
            "name": name,
            "installed": path is not None,
            "version": runner.tool_version([path, *version_args]) if path else None,
            "path": path,
            "install_hint": f"winget install {WINGET_ID[name]}" if os.name == "nt" else f"brew install {name}",
        })
    return out


@router.get("/system/config")
def config(request: Request):
    s = request.app.state.settings
    roots = []
    for root in s.allowed_roots:
        roots.append({"path": str(root), "exists": os.path.isdir(root), "directories": root_folders(root)})
    return {"allowed_roots": roots, "timeout_seconds": s.timeout_seconds}
