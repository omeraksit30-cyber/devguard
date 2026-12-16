"""Prepare an identical, isolated DevGuard environment for one usability-test participant.

python scripts/study_setup.py --version v1 --participant P01 --app-dir ../devguard-v1
python scripts/study_setup.py --version v2 --participant P03 --app-dir .
python scripts/study_setup.py --apply-fix P03
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "fixtures"
PORTS = {"v1": 8001, "v2": 8002}

# Runs inside --app-dir, so the incomplete scan is made by the version under test.
SEED = """
import sys
from pathlib import Path
from devguard import db
from devguard.config import load_settings
from devguard.orchestrator import Orchestrator
s = load_settings(Path(sys.argv[1]))
db.init_db(s.database)
conn = db.connect(s.database)
scan_id = db.create_scan(conn, sys.argv[2], "nightly check")
orchestrator = Orchestrator(s)
orchestrator.run_scan(scan_id)
orchestrator.shutdown()
print(db.get_scan(conn, scan_id)["status"])
"""


def config(root: Path, port: int, gitleaks: str) -> str:
    return (f"[server]\nport = {port}\n\n[storage]\ndatabase = '{(root / 'devguard.db').as_posix()}'\n\n"
            f"[scan]\nallowed_roots = ['{(root / 'prepared').as_posix()}']\n\n[tools]\ngitleaks = '{gitleaks}'\n")


def create(study: Path, version: str, participant: str, app_dir: Path) -> int:
    root = study / participant
    if root.exists():
        print(f"{root} already exists; use a new participant code.", file=sys.stderr)
        return 1
    if not (app_dir / "devguard" / "app.py").is_file():
        print(f"{app_dir} does not contain DevGuard.", file=sys.stderr)
        return 1
    (root / "prepared").mkdir(parents=True)
    (root / "work").mkdir()
    shutil.copytree(FIXTURES / "vulnerable-app", root / "work" / "shop-api")
    shutil.copytree(FIXTURES / "vulnerable-app", root / "prepared" / "payments")

    # A real scan without Gitleaks: the result is genuinely incomplete, not invented.
    seed_config = root / "seed.toml"
    seed_config.write_text(config(root, PORTS[version], "gitleaks-not-installed"), encoding="utf-8")
    done = subprocess.run([sys.executable, "-c", SEED, str(seed_config), str((root / "prepared" / "payments").resolve())],
                          cwd=app_dir, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(app_dir)})
    seed_config.unlink()
    status = done.stdout.strip().splitlines()[-1] if done.stdout.strip() else "error"
    if status != "partial":
        print(f"The prepared scan ended as '{status}', expected 'partial'.\n{done.stderr[-800:]}", file=sys.stderr)
        return 1

    cfg = root / "devguard.toml"
    cfg.write_text(config(root, PORTS[version], "gitleaks"), encoding="utf-8")
    print(f"Ready: {participant} ({version})")
    print(f"Project for task T1: {root / 'work' / 'shop-api'}")
    print(f"Start: cd '{app_dir}' && DEVGUARD_CONFIG='{cfg}' '{sys.executable}' -m devguard")
    print(f"Open:  http://127.0.0.1:{PORTS[version]}")
    return 0


def apply_fix(study: Path, participant: str) -> int:
    target = study / participant / "work" / "shop-api"
    if not target.is_dir():
        print(f"{target} does not exist.", file=sys.stderr)
        return 1
    for name in ("package.json", "package-lock.json"):
        shutil.copyfile(FIXTURES / "fixed-app" / name, target / name)
    print(f"Dependencies updated in {target}. Secrets and configuration files are unchanged.")
    return 0


def participant_code(value: str) -> str:
    if not re.fullmatch(r"P\d{2}", value):
        raise argparse.ArgumentTypeError("use a code such as P01, never a name")
    return value


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--study-dir", type=Path, default=Path.home() / "devguard-study")
    p.add_argument("--version", choices=sorted(PORTS))
    p.add_argument("--participant", type=participant_code)
    p.add_argument("--app-dir", type=Path, default=REPO)
    p.add_argument("--apply-fix", type=participant_code, metavar="PARTICIPANT")
    a = p.parse_args()
    study = a.study_dir.expanduser().resolve()
    if a.apply_fix:
        return apply_fix(study, a.apply_fix)
    if not (a.version and a.participant):
        p.error("--version and --participant are required")
    return create(study, a.version, a.participant, a.app_dir.expanduser().resolve())


if __name__ == "__main__":
    sys.exit(main())
