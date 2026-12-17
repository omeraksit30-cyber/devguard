"""The usability-test scripts: a participant environment is 'Ready' only when it really is."""

import errno
import importlib.util
import os
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = Path(__file__).resolve().parent / "samples"


def load_script(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


study_setup = load_script("study_setup")

# Stands in for the real Trivy on PATH. TRIVY_FAILS names the subcommand that must fail.
FAKE_TRIVY = f"""#!{sys.executable}
import os, shutil, sys
if "--version" in sys.argv:
    print("Version: 9.9.9"); sys.exit(0)
kind = sys.argv[1]
if kind == os.environ.get("TRIVY_FAILS"):
    print("FATAL failed to download vulnerability DB", file=sys.stderr); sys.exit(1)
sample = {{"fs": "trivy_dependency", "config": "trivy_config"}}[kind]
shutil.copyfile(os.path.join({str(SAMPLES)!r}, sample + "_vulnerable-app.json"), sys.argv[sys.argv.index("--output") + 1])
"""


@pytest.fixture
def study(tmp_path, monkeypatch):
    if os.name == "nt":
        pytest.skip("the fake Trivy is a POSIX script; the study runs on macOS")
    tools = tmp_path / "bin"
    tools.mkdir()
    (tools / "trivy").write_text(FAKE_TRIVY)
    (tools / "trivy").chmod(0o755)
    monkeypatch.setenv("PATH", f"{tools}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.delenv("TRIVY_FAILS", raising=False)
    monkeypatch.setattr(study_setup, "port_in_use", lambda port: False)
    return tmp_path / "study"


def test_ready_when_only_gitleaks_is_missing(study, capsys):
    assert study_setup.create(study, "v2", "P01", ROOT) == 0
    out = capsys.readouterr().out
    assert "Ready: P01 (v2)" in out
    assert "http://127.0.0.1:8102" in out
    assert (study / "P01" / "devguard.toml").is_file()
    assert (study / "P01" / "work" / "shop-api" / "package.json").is_file()


@pytest.mark.parametrize("subcommand,scanner", [("fs", "trivy-dependency"), ("config", "trivy-config")])
def test_not_ready_when_trivy_fails(study, monkeypatch, capsys, subcommand, scanner):
    """The scan is still 'partial' here, so the status alone would hide the failure."""
    monkeypatch.setenv("TRIVY_FAILS", subcommand)
    assert study_setup.create(study, "v2", "P01", ROOT) == 1
    captured = capsys.readouterr()
    assert "Ready" not in captured.out
    assert scanner in captured.err and "failed to download vulnerability DB" in captured.err
    assert not (study / "P01").exists()


def test_failed_setup_leaves_other_participants_alone(study, monkeypatch):
    other = study / "P02" / "devguard.db"
    other.parent.mkdir(parents=True)
    other.write_text("results of P02")
    monkeypatch.setenv("TRIVY_FAILS", "fs")
    assert study_setup.create(study, "v2", "P01", ROOT) == 1
    assert study_setup.create(study, "v2", "P02", ROOT) == 1     # the code is taken: refused, not deleted
    assert other.read_text() == "results of P02"


def test_ports_avoid_the_one_already_used_on_this_computer():
    assert study_setup.PORTS == {"v1": 8101, "v2": 8102}


def test_not_ready_when_the_port_is_taken(study, monkeypatch, capsys):
    monkeypatch.setattr(study_setup, "port_in_use", lambda port: port == 8101)
    assert study_setup.create(study, "v1", "P01", ROOT) == 1
    captured = capsys.readouterr()
    assert "Ready" not in captured.out
    assert "8101" in captured.err
    assert not (study / "P01").exists()
    assert study_setup.create(study, "v2", "P01", ROOT) == 0     # the other version's port is free


def test_port_check_sees_a_real_listener_and_leaves_it_running():
    with socket.socket() as server:
        try:
            server.bind(("127.0.0.1", 0))
        except PermissionError as exc:
            assert exc.errno in (errno.EPERM, errno.EACCES)
            pytest.skip("this environment does not allow listening on a local port")
        server.listen()
        port = server.getsockname()[1]
        assert study_setup.port_in_use(port) is True
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            pass     # still accepting connections
    assert study_setup.port_in_use(port) is False
