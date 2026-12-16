"""Projects: adding a folder from the interface is what permits scanning it."""

import os
from pathlib import Path

import pytest

from conftest import run_scan, symlink_or_skip
from devguard import paths

JSON = {"Content-Type": "application/json"}


@pytest.fixture
def home(tmp_path, monkeypatch):
    """A home folder outside the allowed roots, with one project in it."""
    h = tmp_path / "home"
    (h / "code" / "shop-api" / "src").mkdir(parents=True)
    (h / "code" / "shop-api" / "package-lock.json").write_text("{}")
    (h / "code" / "shop-api" / "Dockerfile").write_text("FROM scratch\n")
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    return h.resolve()


@pytest.fixture
def shop(home):
    return home / "code" / "shop-api"


def add(client, path, expect=201, **body):
    r = client.post("/api/projects", json={"path": str(path), "authorized": True, **body})
    assert r.status_code == expect, r.text
    return r.json()


def listed(client):
    return {p["path"]: p for p in client.get("/api/projects").json()["items"]}


def test_added_project_outside_the_allowed_roots_can_be_scanned(client, tools, shop):
    assert run_scan(client, shop, expect=400)["error"] == "path_not_allowed"
    p = add(client, shop)
    assert p["path"] == str(shop) and p["name"] == "shop-api" and p["source"] == "user" and p["can_scan"] is True
    assert p["latest_scan"] is None and p["fix_count"] is None
    assert run_scan(client, shop)["status"] == "completed"
    assert run_scan(client, shop / "src")["status"] == "completed"      # a folder inside the project
    assert run_scan(client, shop.parent, expect=400)["error"] == "path_not_allowed"


def test_custom_name_and_adding_twice(client, shop):
    p = add(client, shop, name="  Shop  ")
    assert p["name"] == "Shop"
    assert add(client, shop, expect=200)["id"] == p["id"]
    assert len([x for x in client.get("/api/projects").json()["items"] if x["source"] == "user"]) == 1


@pytest.mark.parametrize("authorized", [None, False, "true", 1])
def test_authorisation_must_be_confirmed(client, shop, authorized):
    body = {"path": str(shop)} | ({} if authorized is None else {"authorized": authorized})
    assert client.post("/api/projects", json=body).status_code == 422
    assert str(shop) not in listed(client)


@pytest.mark.parametrize("write", [
    lambda p: f"  {p}\n", lambda p: f'"{p}"', lambda p: f" '{p}' ", lambda p: f"“{p}”", lambda p: "~/code/shop-api",
    lambda p: '"~/code/shop-api"',
])
def test_pasted_paths_are_cleaned(client, tools, shop, write):
    assert add(client, write(shop))["path"] == str(shop)
    assert run_scan(client, write(shop))["target_path"] == str(shop)


@pytest.mark.parametrize("raw", ["", "   ", '""', "code/shop-api", "/no/such/folder", "--config=x", '"-rf"', "/tmp\x00x"])
def test_unusable_paths(client, home, raw):
    r = client.post("/api/projects", json={"path": raw, "authorized": True})
    assert r.status_code in (400, 422)
    if r.status_code == 400:
        assert r.json()["error"] == "path_not_found"


def test_a_file_is_not_a_project(client, shop):
    assert add(client, shop / "package-lock.json", expect=400)["error"] == "path_not_found"


def test_home_and_everything_above_it_are_refused(client, home):
    for p in (home, home.parent, Path(home.anchor)):
        assert add(client, p, expect=400)["error"] == "path_too_broad"


@pytest.mark.parametrize("name", [".ssh", ".aws", ".gnupg", ".config", "Library", "AppData"])
def test_private_folders_in_home_are_refused(client, home, name):
    (home / name / "inner").mkdir(parents=True)
    for p in (home / name, home / name / "inner"):
        assert add(client, p, expect=400)["error"] == "path_too_broad"


@pytest.mark.skipif(os.name == "nt", reason="POSIX system folders")
@pytest.mark.parametrize("path", ["/", "/etc", "/usr", "/usr/lib", "/bin", "/sbin"])
def test_system_folders_are_refused(client, home, path):
    assert add(client, path, expect=400)["error"] == "path_too_broad"


@pytest.mark.skipif(os.name != "posix" or not Path("/System/Library").is_dir(), reason="macOS only")
@pytest.mark.parametrize("path", ["/System", "/Library", "/system/library", "/private", "/private/etc"])
def test_macos_system_folders_are_refused_in_any_spelling(client, home, path):
    assert add(client, path, expect=400)["error"] == "path_too_broad"


def test_another_spelling_of_home_is_refused(client, home):
    other = Path(str(home)[:-4] + "HOME")
    if not other.is_dir():
        pytest.skip("this file system is case-sensitive")
    assert add(client, other, expect=400)["error"] == "path_too_broad"


def test_symlink_is_judged_by_where_it_leads(client, home, shop):
    (home / ".ssh").mkdir()
    symlink_or_skip(home / "code" / "keys", home / ".ssh", target_is_directory=True)
    assert add(client, home / "code" / "keys", expect=400)["error"] == "path_too_broad"
    symlink_or_skip(home / "code" / "shop-link", shop, target_is_directory=True)
    assert add(client, home / "code" / "shop-link")["path"] == str(shop)


def test_project_replaced_by_a_symlink_loses_its_permission(client, tools, home, shop):
    add(client, shop)
    secret = home / "elsewhere"
    secret.mkdir()
    shop.rename(home / "moved")
    symlink_or_skip(shop, secret, target_is_directory=True)
    assert run_scan(client, shop, expect=400)["error"] == "path_not_allowed"
    assert listed(client)[str(shop)]["can_scan"] is False
    assert tools.calls == []


def test_removed_project_keeps_its_scans_but_cannot_be_scanned(client, tools, shop):
    p = add(client, shop)
    s = run_scan(client, shop)
    assert client.delete(f"/api/projects/{p['id']}", headers=JSON).json() == {"deleted": p["id"]}
    assert client.get(f"/api/scans/{s['id']}").status_code == 200
    entry = listed(client)[str(shop)]
    assert (entry["id"], entry["source"], entry["can_scan"]) == (None, "history", False)
    assert run_scan(client, shop, expect=400)["error"] == "path_not_allowed"
    assert client.delete(f"/api/projects/{p['id']}", headers=JSON).json()["error"] == "project_not_found"


def test_list_merges_sources_without_duplicates(client, tools, project, shop):
    run_scan(client, project)
    add(client, project)
    add(client, shop)
    items = client.get("/api/projects").json()["items"]
    assert sorted(p["path"] for p in items) == sorted({str(project), str(shop)})
    (project.parent / "other").mkdir()
    (project.parent / ".hidden").mkdir()
    assert listed(client)[str(project.parent / "other")]["source"] == "config"
    assert str(project.parent / ".hidden") not in listed(client)


def test_bundled_fixtures_are_samples(tmp_path):
    from fastapi.testclient import TestClient
    from devguard.app import create_app
    from devguard.config import PROJECT_ROOT, load_settings
    import dataclasses

    s = dataclasses.replace(load_settings(PROJECT_ROOT / "devguard.toml"), database=tmp_path / "s.db")
    with TestClient(create_app(s), base_url="http://127.0.0.1:8000") as c:
        found = {p["name"]: p["source"] for p in c.get("/api/projects").json()["items"]}
    assert found == {"fixed-app": "sample", "vulnerable-app": "sample"}


def test_counts_cover_open_findings_of_the_latest_scan(client, tools, shop):
    add(client, shop)
    s = run_scan(client, shop)
    p = listed(client)[str(shop)]
    assert p["latest_scan"]["id"] == s["id"] and p["latest_scan"]["findings_total"] == s["summary"]["total"]
    assert p["by_severity"] == s["summary"]["by_severity"]
    assert 0 < p["fix_count"] < s["summary"]["total"] and p["not_checked"] == []
    for f in client.get(f"/api/scans/{s['id']}/findings").json()["items"]:
        client.put(f"/api/findings/{f['id']}/triage", json={"status": "acknowledged"})
    p = listed(client)[str(shop)]
    assert p["fix_count"] == 0 and sum(p["by_severity"].values()) == 0
    assert p["latest_scan"]["findings_total"] == s["summary"]["total"]       # triaged, not clean


def test_what_was_not_checked_is_listed(client, tools, project):
    tools.missing.add("gitleaks")
    (project / "Dockerfile").unlink()
    run_scan(client, project)
    p = listed(client)[str(project)]
    assert p["latest_scan"]["incomplete"] is True
    assert [(n["category"], n["status"]) for n in p["not_checked"]] == [("secret", "not_installed"), ("config", "skipped")]


def test_most_serious_first_and_incomplete_before_clean(client, tools, settings):
    root = settings.allowed_roots[0]
    for name in ("a-clean", "b-unscanned", "c-incomplete", "d-serious"):
        (root / name).mkdir()
        (root / name / "package-lock.json").write_text("{}")
        (root / name / "Dockerfile").write_text("FROM scratch\n")
    tools.mode.update(dependency="clean", secret="clean", config="clean")
    run_scan(client, root / "a-clean")
    tools.missing.add("gitleaks")
    run_scan(client, root / "c-incomplete")
    tools.missing.clear()
    tools.mode.clear()
    run_scan(client, root / "d-serious")
    assert [p["name"] for p in client.get("/api/projects").json()["items"]] == \
        ["d-serious", "c-incomplete", "b-unscanned", "a-clean"]


def test_projects_endpoints_keep_the_request_checks(client, shop):
    body = {"path": str(shop), "authorized": True}
    assert client.post("/api/projects", json=body, headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.post("/api/projects", content="x", headers={"Content-Type": "text/plain"}).status_code == 403
    assert client.get("/api/projects", headers={"Host": "evil.example"}).status_code == 403
    assert client.delete("/api/projects/1").status_code == 403


def test_display_path_shortens_home_only(client, home, shop, project):
    add(client, shop)
    found = listed(client)
    assert found[str(shop)]["display_path"] == os.path.join("~", "code", "shop-api")
    assert found[str(project)]["display_path"] == str(project)


def test_clean_path_leaves_inner_quotes_and_spaces():
    assert paths.clean_path("/a/it's here/b") == Path("/a/it's here/b")
