import { api } from "../api.js";
import {
  CATEGORIES, CATEGORY_LABEL, SCANNER_LABEL, baseName, copyBox, errorBox, fmtDuration, fmtTime, h, incompleteBadge, isIncomplete, loading, mount,
  riskLevelLabel, riskText, safeLink, severityBadge, statusBadge, statusLabel, table, TOOL_LABEL,
} from "../dom.js";
import { STATUSES, mark, onTriage } from "./triage.js";

// Why a category has no result, in plain words and in the past tense: the tool may be installed by now.
// Raw scanner output stays in the scan details.
export function notChecked({ category, scanner, status, reason }) {
  const why = { not_installed: `${TOOL_LABEL[scanner]} was not installed`, timeout: "the check took too long",
    failed: "the check failed", skipped: reason }[status] ?? "the result is unknown";
  return `${CATEGORY_LABEL[category]} were not checked: ${why}`;
}

export const SCAN_HEADERS = ["Scan", "Time", "Target", "Label", "Status", { num: "Duration" }, { num: "Findings" }, { num: "Risk" }];
export const scanRow = (s) => h("tr", {},
  h("td", {}, h("a", { href: `#/scans/${s.id}`, text: `#${s.id}` })),
  h("td", { class: "small", text: fmtTime(s.started_at ?? s.created_at) }),
  h("td", { class: "wrap", title: s.target_path, text: baseName(s.target_path) }),
  h("td", { class: "wrap", text: s.label ?? "—" }),
  h("td", {}, statusBadge(s.status)),
  h("td", { class: "num", text: fmtDuration(s.elapsed_ms) }),
  h("td", { class: "num" }, s.incomplete ? h("span", { class: "badge st-warn", text: "Incomplete" })
    : (s.status === "completed" ? String(s.findings_total) : "—")),
  h("td", { class: "num", text: riskText(s.risk_score, isIncomplete(s)) }));

export function riskCard(summary) {
  const r = summary.risk;
  return h("div", { class: "card" },
    h("div", { class: "stat-label", text: "Risk score" }),
    h("div", { class: "row" },
      h("span", { class: "stat", text: riskText(r.score, r.incomplete) }),
      h("span", { class: "badge st-neutral", text: "Level: " + riskLevelLabel(r.level) })),
    incompleteBadge(r) ? h("p", {}, incompleteBadge(r)) : null,
    r.incomplete ? h("p", { class: "small muted", text: r.score > 0
      ? "Lower bound: scanners that did not run are not counted."
      : "No score available: the scanners that did not run could not report findings." }) : null,
    h("p", { class: "small muted", text: "Heuristic indicator, not a CVSS score." }));
}

// A number is shown only when the scanner succeeded. Otherwise: status badge + reason, never "0".
export function categoryCards(summary) {
  return CATEGORIES.map((c) => {
    const e = summary.by_category[c];
    const ok = e.status === "success";
    return h("div", { class: "card" },
      h("div", { class: "stat-label", text: CATEGORY_LABEL[c] }),
      ok ? h("div", { class: "stat", text: String(e.count) }) : h("p", {}, statusBadge(e.status)),
      h("p", { class: "small muted", text: ok ? (e.count === 1 ? "finding" : "findings")
        : (e.reason || (e.status === "pending" || e.status === "running" ? "Scanner has not finished yet." : "Result unknown — not clean.")) }));
  });
}

// partial: more rows exist than are listed, so group headings show no count.
// onOpen gets the finding and the ids of all rows in the order shown.
export function findingsTable(items, { onOpen, group = false, partial = false, emptyText = "No findings match." } = {}) {
  if (!items.length) return h("div", { class: "table-wrap" }, h("p", { class: "state", text: emptyText }));
  const ids = (group ? CATEGORIES.flatMap((c) => items.filter((f) => f.category === c)) : items).map((f) => f.id);
  const row = (f) => h("tr", { class: f.triage_status === "false_positive" ? "fp" : null },
    h("td", {}, severityBadge(f.severity)),
    h("td", { class: "wrap" }, onOpen
      ? h("button", { class: "linklike", type: "button", onclick: () => onOpen(f, ids), text: f.title })
      : h("a", { href: `#/findings/${f.id}`, text: f.title }),
      h("span", { class: "finding-id mono", text: f.rule_or_vulnerability_id })),
    h("td", { class: "wrap mono", text: f.affected_target }),
    h("td", {}, statusBadge(f.triage_status ?? "open")));
  let rows;
  if (group) {
    rows = CATEGORIES.flatMap((c) => {
      const part = items.filter((f) => f.category === c);
      return part.length ? [h("tr", { class: "group-row" }, h("td", { colspan: 4, text: CATEGORY_LABEL[c] + (partial ? "" : ` (${part.length})`) })), ...part.map(row)] : [];
    });
  } else rows = items.map(row);
  return table(["Severity", "Finding", "Where", "Status"], rows);
}

// Finding detail body, used by both the drawer and the standalone page.
export function findingDetail(id) {
  const box = h("div", {}, loading());
  const load = async () => {
    try {
      const f = await api.get(`/findings/${id}`);
      mount(box, render(f));
    } catch (err) { mount(box, errorBox(err, load)); }
  };
  onTriage(() => box.isConnected, ({ ids, undone }) => { if (undone && ids.includes(Number(id))) load(); });

  function render(f) {
    const kv = (k, v) => (v === null || v === undefined || v === "" ? [] : [h("dt", { text: k }), h("dd", {}, v)]);
    let saved = { status: f.triage.status, note: f.triage.note ?? "" };
    let saving = false;
    const buttons = STATUSES.map((st) => h("button", { class: "btn", type: "button", text: statusLabel(st), onclick: () => save(st, statusError) }));
    const press = (status) => buttons.forEach((b, i) => b.setAttribute("aria-pressed", String(STATUSES[i] === status)));
    const statusError = h("div", { role: "alert" }), noteError = h("div", { role: "alert" });
    const note = h("textarea", { id: "triage-note", maxlength: 1000, value: saved.note, "aria-describedby": "note-hint" });
    press(saved.status);

    // The pressed button changes at once. If saving fails it goes back and the reason is shown next to the control.
    async function save(status, error) {
      const text = note.value.trim();
      const noteChanged = text !== saved.note;
      if (saving || (status === saved.status && !noteChanged)) return;
      saving = true;
      mount(statusError); mount(noteError); press(status);
      try {
        await mark(f.scan_id, [f.id], status, noteChanged ? text : undefined);
        saved = { status, note: text };
      } catch (err) {
        press(saved.status);
        mount(error, h("div", { class: "banner error", text: `Not saved. ${err.message}` }));
      }
      saving = false;
    }

    const location = f.file_path ? f.file_path + (f.line_start ? `:${f.line_start}${f.line_end && f.line_end !== f.line_start ? "–" + f.line_end : ""}` : "") : null;

    return [
      h("div", { class: "row statuses", role: "group", "aria-label": "Status" }, buttons), statusError,
      h("p", { class: "small muted", text: "Applies to this finding in every scan of this folder. False alarms are hidden and do not count towards the risk score." }),
      h("div", { class: "row" }, severityBadge(f.severity), h("span", { class: "badge st-neutral", text: CATEGORY_LABEL[f.category] ?? f.category })),
      h("h2", { class: "detail-title", text: f.title }),
      h("p", { class: "sub mono", text: location ?? f.affected_target }),
      h("div", { class: "remediation" }, h("h3", { text: "Remediation" }), h("div", { class: "pre", text: f.remediation })),
      f.category === "secret"
        ? h("div", { class: "banner info", text: "Value redacted — DevGuard never stores or displays matched secrets." }) : null,
      f.description ? h("div", { class: "section" }, h("h3", { text: "Description" }), h("div", { class: "pre", text: f.description })) : null,
      h("details", { class: "section" }, h("summary", { text: "Technical details" }), h("dl", { class: "kv" },
        kv("ID", h("span", { class: "mono", text: f.rule_or_vulnerability_id })),
        kv("Affected target", h("span", { class: "mono", text: f.affected_target })),
        kv("File", location && h("span", { class: "mono", text: location })),
        kv("Resource", f.resource),
        kv("Package", f.package_name),
        kv("Comes in through", f.direct_parent && f.direct_parent !== f.affected_target ? h("span", { class: "mono", text: f.direct_parent }) : null),
        kv("Installed version", f.installed_version && h("span", { class: "mono", text: f.installed_version })),
        kv("Fixed version", f.category === "dependency" ? h("span", { class: "mono", text: f.fixed_version ?? "none published" }) : null),
        kv("Original rating", f.category === "secret"
          ? "Gitleaks does not assign severity; DevGuard treats potential secrets as High."
          : (f.original_severity ?? "not provided")),
        kv("Scanner", `${SCANNER_LABEL[f.scanner] ?? f.scanner}${f.scanner_version ? " " + f.scanner_version : ""}`),
        kv("Occurrences", f.occurrences > 1 ? String(f.occurrences) : null),
        kv("Reference", f.reference_url ? safeLink(f.reference_url) : null),
        kv("Fingerprint", copyBox(f.fingerprint, f.fingerprint.slice(0, 16) + "…")),
        kv("First seen", fmtTime(f.first_seen)),
        kv("Seen in scans", h("span", {}, f.seen_in_scans.flatMap((sid, i) => [i ? ", " : "", h("a", { href: `#/scans/${sid}`, text: `#${sid}` })]))))),
      h("form", { class: "section", onsubmit: (ev) => { ev.preventDefault(); save(saved.status, noteError); } },
        h("div", { class: "field" }, h("label", { for: "triage-note" }, "Note ", h("span", { class: "hint", id: "note-hint", text: "Do not paste secret values here." })), note),
        noteError, h("button", { class: "btn", type: "submit", text: "Save note" })),
    ];
  }
  load();
  return box;
}

let activeDrawerClose = null;

// ids: the findings in the order they are listed behind the drawer, for Previous and Next.
export function openFindingDrawer(id, ids = [id]) {
  activeDrawerClose?.();
  const previous = document.activeElement;
  const outside = [...document.querySelectorAll("body > header, body > main, body > footer")];
  outside.forEach((el) => { el.inert = true; });
  const close = () => {
    activeDrawerClose = null;
    outside.forEach((el) => { el.inert = false; });
    backdrop.remove();
    drawer.remove();
    document.removeEventListener("keydown", onKey);
    window.removeEventListener("hashchange", close);
    if (previous?.isConnected) previous.focus?.();
  };
  activeDrawerClose = close;
  const onKey = (ev) => { if (ev.key === "Escape") close(); };
  const backdrop = h("div", { class: "drawer-backdrop", onclick: close });
  const closeBtn = h("button", { class: "btn small", type: "button", onclick: close, text: "Close" });
  const asPage = h("a", { class: "small", onclick: close, text: "Open as page" });
  let at = ids.indexOf(id);
  const step = (text, by) => h("button", { class: "btn small", type: "button", text, onclick: () => { at += by; show(); } });
  const back = step("Previous", -1), next = step("Next", 1);
  const body = h("div", {});
  const show = () => {
    const other = document.activeElement === back ? next : document.activeElement === next ? back : null;
    back.disabled = at <= 0;
    next.disabled = at >= ids.length - 1;
    if (other && (other === back ? next : back).disabled) other.focus();   // a disabled button would lose the focus
    asPage.setAttribute("href", `#/findings/${ids[at]}`);
    mount(body, findingDetail(ids[at]));
    drawer.scrollTop = 0;
  };
  // Not aria-modal: the page behind is inert, but the Undo message must stay reachable.
  const drawer = h("aside", { class: "drawer", role: "dialog", "aria-label": "Finding detail" },
    h("div", { class: "drawer-head" }, h("div", { class: "row" }, ids.length > 1 ? [back, next] : null), h("div", { class: "row" }, asPage, closeBtn)), body);
  show();
  document.getElementById("toast").before(backdrop, drawer);
  document.addEventListener("keydown", onKey);
  window.addEventListener("hashchange", close, { once: true });
  closeBtn.focus();
  return close;
}
