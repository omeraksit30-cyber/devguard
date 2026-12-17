"""Prepare an identical, isolated DevGuard environment for one usability-test participant.

python scripts/study_setup.py --version v1 --participant P01 --app-dir ../devguard-v1
python scripts/study_setup.py --version v2 --participant P03 --app-dir .
python scripts/study_setup.py --apply-fix P03
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "fixtures"
PORTS = {"v1": 8101, "v2": 8102}
# The prepared scan must be incomplete for exactly one reason: Gitleaks is missing.
EXPECTED_RUNS = {"trivy-dependency": "success", "gitleaks": "not_installed", "trivy-config": "success"}

# Runs inside --app-dir, so the incomplete scan is made by the version under test.
SEED = """
import json, sys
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
print(json.dumps({r["scanner"]: [r["status"], r["error_message"]] for r in db.get_scanner_runs(conn, scan_id)}))
"""


def port_in_use(port: int) -> bool:
    """Only looks: connects and tries to bind, never touches the program that owns the port."""
    for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
        try:
            with socket.socket(family) as s:
                s.settimeout(1)
                if s.connect_ex((host, port)) == 0:
                    return True
        except OSError:
            continue     # this address family is not available here
    with socket.socket() as s:
        if os.name == "posix":     # like the server itself, so a port that was just released counts as free
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError as exc:
            return exc.errno == errno.EADDRINUSE
    return False


def setup_problems(done: subprocess.CompletedProcess) -> list[str]:
    """Why the prepared scan is not the one the study needs; empty when it is."""
    lines = done.stdout.strip().splitlines()
    try:
        runs = json.loads(lines[-1]) if done.returncode == 0 and lines else None
    except ValueError:
        runs = None
    if not isinstance(runs, dict):
        return [f"the scan did not run: {done.stderr.strip()[-800:] or 'no output'}"]
    problems = []
    for scanner, expected in EXPECTED_RUNS.items():
        status, message = runs.get(scanner, ["missing", None])
        if status != expected:
            problems.append(f"{scanner}: {status}, expected {expected}" + (f". {message.strip()[-600:]}" if message else ""))
    return problems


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
    port = PORTS[version]
    if port_in_use(port):
        print(f"Port {port} is already in use by another program, so {version} cannot start there. Nothing was created "
              f"and that program was not touched.\nIf it is an earlier DevGuard session, stop it with Ctrl+C in its "
              f"terminal. To see what uses the port: lsof -nP -iTCP:{port} -sTCP:LISTEN", file=sys.stderr)
        return 1
    ready = False
    try:
        ready = prepare(root, port, version, participant, app_dir)
    finally:
        if not ready:     # also after Ctrl+C: a half-made environment must not be used in a session
            shutil.rmtree(root, ignore_errors=True)
            print(f"{root} could not be removed completely; delete it by hand." if root.exists()
                  else f"{root} was removed. Fix the cause and run the same command again.", file=sys.stderr)
    return 0 if ready else 1


def prepare(root: Path, port: int, version: str, participant: str, app_dir: Path) -> bool:
    (root / "prepared").mkdir(parents=True)
    (root / "work").mkdir()
    shutil.copytree(FIXTURES / "vulnerable-app", root / "work" / "shop-api")
    shutil.copytree(FIXTURES / "vulnerable-app", root / "prepared" / "payments")

    # A real scan without Gitleaks: the result is genuinely incomplete, not invented.
    seed_config = root / "seed.toml"
    seed_config.write_text(config(root, port, "gitleaks-not-installed"), encoding="utf-8")
    done = subprocess.run([sys.executable, "-c", SEED, str(seed_config), str((root / "prepared" / "payments").resolve())],
                          cwd=app_dir, capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(app_dir)})
    seed_config.unlink()
    problems = setup_problems(done)
    if problems:
        print("Not ready. The prepared scan is not usable:", *(f"- {p}" for p in problems), sep="\n", file=sys.stderr)
        return False

    cfg = root / "devguard.toml"
    cfg.write_text(config(root, port, "gitleaks"), encoding="utf-8")
    print(f"Ready: {participant} ({version})")
    print(f"Project for task T1: {root / 'work' / 'shop-api'}")
    print(f"Start: cd '{app_dir}' && DEVGUARD_CONFIG='{cfg}' '{sys.executable}' -m devguard")
    print(f"Open:  http://127.0.0.1:{port}")
    return True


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
