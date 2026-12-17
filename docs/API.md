# DevGuard HTTP API

Base path `/api`. All responses are JSON unless stated. Interactive documentation is served at `/docs` from local files (no CDN).

**Errors** always have the shape `{"error": "<code>", "message": "<readable text>"}`.

**Security rules**

- The server binds to `127.0.0.1` only. CORS is disabled.
- `POST`, `PUT`, `PATCH` and `DELETE` require `Content-Type: application/json` (`403 json_required`). If an `Origin` header is present it must be `http://127.0.0.1:<port>` or `http://localhost:<port>` (`403 origin_not_allowed`).
- Every request must carry a `Host` header of `127.0.0.1` or `localhost`, with or without the configured port (`403 host_not_allowed`). `/api/*` requests sent with `Sec-Fetch-Site: cross-site` are refused (`403 origin_not_allowed`).
- Every response carries `Content-Security-Policy`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- Validation failures return `422 validation_error` naming the fields only; submitted values are never echoed.

## System

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/health` | `{"status": "ok"}` |
| GET | `/api/system/tools` | List of `{name, installed, version, path, install_hint}` for Trivy and Gitleaks |
| GET | `/api/system/config` | `{allowed_roots: [{path, exists, directories[]}], timeout_seconds}` |

## Projects

A project is a folder the user added and confirmed. Adding it is the permission to scan it.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/projects` | `{"items": [...]}`: added projects, folders under `allowed_roots`, and folders known only from past scans. Most serious first. |
| POST | `/api/projects` | Body `{"path": str, "authorized": true, "name": str?}` → `201` with the project, `200` if it was already added. The path may have surrounding spaces or quotes and may start with `~`. `400 path_not_found`, `400 path_too_broad` (disk root, home folder, system or settings folder), `422` unless `authorized` is `true`. |
| DELETE | `/api/projects/{id}` | Removes the project from the list and withdraws the permission. Its scans are kept. `404 project_not_found`. |

Project fields: `id` (`null` if the folder was not added), `path`, `display_path` (with `~`), `name`, `source` (`user`\|`config`\|`sample`\|`history`), `can_scan`, `latest_scan` (scan brief with `incomplete` and `findings_total`, or `null`), `fix_count` and `by_severity` (open findings of the latest scan; `null` while there is no finished result), `not_checked[]` (`{category, scanner, status, reason}` for every check without a result).

## Scans

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/scans` | Body `{"target_path": str, "label": str?}` → `202` with the scan object. `400 path_not_allowed` if the path is not a directory inside an added project or an allowed root. |
| GET | `/api/scans` | Newest first. Query: `target_path`, `status`, `limit` (default 50, max 200), `offset`. Returns `{"items": [...], "targets": [...]}`; each item adds `incomplete`, `scanners_not_run`, `findings_total`. |
| GET | `/api/scans/{id}` | Scan + `scanner_runs[]` + `summary` + `previous_scan_id` (the last completed or partial scan of the same folder before this one, or `null`). `404 scan_not_found`. |
| GET | `/api/scans/{id}/actions` | The fix list: `{items, open_findings, acknowledged, false_alarms}`, see below. `404 scan_not_found`. |
| DELETE | `/api/scans/{id}` | Deletes the scan and its findings. `409 scan_running` while running. |

Scan `status`: `queued`, `running`, `completed`, `partial`, `failed`.
Scanner run `status`: `pending`, `running`, `success`, `failed`, `timeout`, `not_installed`, `skipped`.

`summary`:

```json
{
  "total": 23,
  "false_positives": 0,
  "by_severity": {"critical": 2, "high": 9, "medium": 8, "low": 4, "informational": 0},
  "by_category": {
    "dependency": {"status": "success", "count": 14, "reason": null},
    "secret":     {"status": "timeout", "count": null, "reason": "Timed out after 300 seconds"},
    "config":     {"status": "success", "count": 9, "reason": null}
  },
  "risk": {"score": 85, "level": "severe", "incomplete": true, "scanners_not_run": 1,
           "parts": [{"severity": "critical", "count": 2, "weight": 10}, {"severity": "high", "count": 9, "weight": 5}, "..."]}
}
```

`count` is `null`, never `0`, unless the scanner run status is `success`. `risk.level` is `none`, `low`, `moderate`, `high`, `severe`, or `unknown` (score 0 on an incomplete scan); it is `null` while the scan is running. `risk.parts` explains the score: findings that are not false alarms, per severity, times the weight. It uses the current marks, so for an older scan it can differ from the stored `score`.

### Fix list

`items` groups the open findings into things to do, most serious first. Every open finding is in exactly one item.

| Field | Description |
|-------|-------------|
| `key` | Stable identifier of the item within the scan |
| `category`, `file_path`, `severity` | `severity` is the highest one in the item |
| `finding_ids`, `finding_count`, `risk_points` | The findings covered, and what they add to the risk score |
| `package`, `installed_version` | Dependencies only: the direct dependency to update |
| `target_version`, `major_change` | Dependencies only: the smallest version that covers every advisory, or `null`; whether it is a new major version |
| `via_packages` | Dependencies only: packages it brings in that have findings |
| `unfixed_count` | Dependencies only: findings without a published fix |
| `command` | Dependencies only: command to copy, or `null` when no safe command exists. DevGuard never runs it. |
| `ecosystem` | Dependencies only: `npm` |

## Findings

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/scans/{id}/findings` | `{"total": n, "items": [...]}`, filtered and sorted |
| GET | `/api/findings/{id}` | One finding plus `target_path`, `scanner_version`, `triage {status, note, updated_at}`, `seen_in_scans[]` and `fix`. `fix` is the fix-list item that covers this finding, also when the finding itself is marked; it is `null` for secrets and configurations. `404 finding_not_found`. |

Query parameters for the list: `category` (`dependency`\|`secret`\|`config`), `severity` (repeatable), `scanner`, `triage` (`open`\|`acknowledged`\|`false_positive`\|`all`; omitted = everything except false positives), `q` (searches title, ID and affected target), `sort` (`severity`\|`category`\|`target`), `limit` (default 500, max 2000), `offset`. List items include `triage_status` and `triage_note`. Finding fields are described in [DATA_MODEL.md](DATA_MODEL.md).

## Compare

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/compare?base={id}&head={id}` | `409 scan_not_comparable` unless both scans are `completed` or `partial`; `400 same_scan` if the IDs are equal. |

Response: `base`, `head` (scan briefs), `targets_differ`, `fully_comparable`, `categories[]`, `totals {new, resolved, persistent}`, `risk {base, head, delta}`, and the three finding lists `new`, `resolved`, `persistent`.

A category is comparable only if its scanner run is `success` in both scans. Otherwise:

```json
{"category": "secret", "comparable": false, "reason": "gitleaks did not complete in scan #7 (timeout)",
 "new": null, "resolved": null, "persistent": null}
```

and none of its findings appear in any list.

## Triage

| Method | Path | Description |
|--------|------|-------------|
| PUT | `/api/findings/{id}/triage` | Body `{"status": "open"\|"acknowledged"\|"false_positive", "note": str?}` (note ≤ 1000 characters). A note that is not sent is removed. Returns `{finding_id, triage, latest_scan_id, risk_score}`. |
| PUT | `/api/scans/{id}/triage` | Marks 1–500 findings of one scan at once. Body `{"finding_ids": [int], "status": ..., "note": str?}`. All or nothing: `400 finding_not_in_scan` if one ID is not in this scan. A note that is not sent stays as it is; `null` or an empty note removes it. Returns `{updated, previous: [{finding_id, status, note}], risk_score}`. |

To undo a change, send the statuses and notes from `previous` back, one request per group of equal values.

| API value | Word in the interface and in Markdown and HTML exports |
|-----------|--------------------------------------------------------|
| `open` | Open |
| `acknowledged` | Known, fix later |
| `false_positive` | False alarm |

Triage is keyed by `(target_path, fingerprint)`, so it applies to the same finding in every scan of that target. The risk score of the target's latest finished scan is recalculated once per request.

## Export

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/scans/{id}/export?format=json\|md\|html` | File download (`Content-Disposition: attachment`). `409 scan_not_finished` while the scan is queued or running. |

## Evaluation

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/evaluation/run` | Starts the fixture evaluation → `202`. `409 evaluation_running` if one is in progress. |
| GET | `/api/evaluation/runs` | `{"items": [...]}`, newest first |
| GET | `/api/evaluation/runs/{id}` | One run. `status`: `running`, `passed`, `failed`, `error`. `results` holds `environment`, `scans`, `comparison` and `checks[] {id, name, passed, evidence}`. |
| GET | `/api/evaluation/runs/{id}/export` | Evidence as a Markdown file download |
