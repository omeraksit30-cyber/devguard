"""Group raw findings into the few things a developer actually has to do. Pure functions, no I/O."""

from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from .risk import WEIGHTS
from ..models import SEVERITY_ORDER

_VERSION = re.compile(r"^[v=>~^\s]*(\d+(?:\.\d+)*)(?:\+[\w.]+)?$")
# Package names come from the scanned project, so they are untrusted. A command is offered only for
# names that cannot carry shell syntax or be read as an option.
_SAFE_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$", re.IGNORECASE)
_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}
_CATEGORY_RANK = {"secret": 0, "dependency": 1, "config": 2}


def parse_version(raw: str | None) -> tuple[int, ...] | None:
    """'>=4.17.19' -> (4, 17, 19). Pre-releases and unparsable values -> None."""
    m = _VERSION.match((raw or "").strip())
    if not m:
        return None
    parts = tuple(int(p) for p in m.group(1).split("."))
    return parts + (0,) * (3 - len(parts))


def target_version(installed: str | None, fixed_lists: Iterable[str | None]) -> tuple[str | None, bool]:
    """Smallest version that covers every advisory of one package: (version, is_major_change).

    Each advisory lists one fixed version per release line. Take the lowest one above the installed
    version in the same major line, else the lowest one above it; the package needs the maximum.
    Advisories without a fixed version are ignored here and reported as `unfixed_count`.
    """
    current = parse_version(installed)
    if current is None:
        return None, False
    needed = []
    for raw in fixed_lists:
        above = sorted(v for v in (parse_version(p) for p in (raw or "").split(",")) if v and v > current)
        if above:
            needed.append(next((v for v in above if v[0] == current[0]), above[0]))
    if not needed:
        return None, False
    best = max(needed)
    return ".".join(map(str, best)), best[0] != current[0]


def fix_command(ecosystem: str, package: str, version: str | None) -> str | None:
    """Copyable command that raises a direct dependency. None when no safe command exists."""
    if not version or not _SAFE_NAME.match(package) or parse_version(version) is None:
        return None
    return {
        "npm": f'npm install "{package}@^{version}"',
        "poetry": f'poetry add "{package}@^{version}"',
        "uv": f'uv add "{package}>={version}"',
        "pipenv": f'pipenv install "{package}>={version}"',
    }.get(ecosystem)  # pip has no command: the UI shows the requirements.txt line to change


def _group_key(f: Mapping[str, Any]) -> tuple:
    if f["category"] == "dependency":
        # A transitive package is fixed by updating the direct dependency that brings it in.
        owner = f.get("direct_parent") or f"{f['package_name']}@{f['installed_version']}"
        return "dependency", f.get("file_path") or "", owner
    return f["category"], f.get("file_path") or f["affected_target"], ""


def build_actions(findings: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Open findings only: pass the list without false positives and acknowledged findings."""
    groups: dict[tuple, list[Mapping[str, Any]]] = {}
    for f in findings:
        groups.setdefault(_group_key(f), []).append(f)

    actions = []
    for (category, file_path, owner), items in groups.items():
        items = sorted(items, key=lambda f: (_RANK[f["severity"]], f["rule_or_vulnerability_id"]))
        action: dict[str, Any] = {
            "key": "|".join((category, file_path, owner)),
            "category": category,
            "file_path": file_path or None,
            "severity": items[0]["severity"],
            "risk_points": sum(WEIGHTS[f["severity"]] for f in items),
            "finding_ids": [f["id"] for f in items],
            "finding_count": len(items),
        }
        if category == "dependency":
            name, _, installed = owner.rpartition("@")
            own = [f for f in items if f["package_name"] == name and f["installed_version"] == installed]
            version, major = target_version(installed, [f["fixed_version"] for f in own])
            unfixed = sum(1 for f in items
                          if target_version(f["installed_version"], [f["fixed_version"]])[0] is None)
            ecosystem = items[0].get("ecosystem") or "npm"
            # Only transitive packages are affected: ask for the newest release in the same line.
            wanted = None if unfixed == len(items) else version or (installed if not own else None)
            action.update(package=name, installed_version=installed, target_version=version, major_change=major,
                          ecosystem=ecosystem, unfixed_count=unfixed,
                          via_packages=sorted({f["package_name"] for f in items} - {name}),
                          command=fix_command(ecosystem, name, wanted))
        actions.append(action)
    return sorted(actions, key=lambda a: (_RANK[a["severity"]], _CATEGORY_RANK[a["category"]],
                                          -a["risk_points"], a["key"]))


def direct_parents(packages: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """Trivy `Packages` -> {package id: id of the direct dependency that brings it in}.

    Breadth-first from every direct dependency, so the closest direct dependency wins; ties are
    resolved by name to stay reproducible. Packages that cannot be reached are left out.
    """
    graph = {p["ID"]: [d for d in (p.get("DependsOn") or []) if isinstance(d, str)]
             for p in packages if isinstance(p.get("ID"), str)}
    frontier = sorted(p["ID"] for p in packages if p.get("Relationship") == "direct" and p.get("ID") in graph)
    owner = {pid: pid for pid in frontier}
    while frontier:
        following = []
        for pid in frontier:
            for dep in sorted(graph.get(pid, [])):
                if dep not in owner:
                    owner[dep] = owner[pid]
                    following.append(dep)
        frontier = following
    return owner
