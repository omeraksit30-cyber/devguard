import { api, qs } from "../api.js";
import { severityBar } from "../charts.js";
import { CATEGORY_LABEL, SCANNER_LABEL, baseName, fmtDuration, fmtTime, h, mount, riskLevelLabel, riskText, statusBadge, statusLabel, table } from "../dom.js";
import { navigate, parseHash, setQuery } from "../router.js";
import { categoryCards, findingDetail, notChecked, riskCard } from "./components.js";
import { findingsPanel } from "./findings.js";
import { fixList } from "./fixlist.js";
import { moveUndoToMessage, onTriage } from "./triage.js";

const VIEWS = ["fix", "all", "details"];
const busy = (s) => s.status === "queued" || s.status === "running";
const count = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const listed = (words) => (words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);
const sentence = (x) => x.charAt(0).toUpperCase() + x.slice(1);

// Time since a start; nothing is estimated, so there is no percentage.
const since = (iso) => (iso ? `${Math.max(0, Math.floor((Date.now() - new Date(iso)) / 1000))} s` : "—");

function progressPanel(scan) {
  return table(["Scanner", "Status", "Version", { num: "Duration" }, "Result"], scan.scanner_runs.map((r) => h("tr", {},
    h("td", { text: SCANNER_LABEL[r.scanner] ?? r.scanner }),
    h("td", {}, statusBadge(r.status)),
    h("td", { class: "mono", text: r.tool_version ?? "—" }),
    h("td", { class: "num", text: r.status === "running" ? since(r.started_at) : fmtDuration(r.elapsed_ms) }),
    h("td", { class: "wrap" }, r.status === "success" ? `${r.findings_count} finding(s)`
      : (r.skip_reason || r.error_message || (r.status === "pending" || r.status === "running" ? "…" : "Result unknown"))))));
}

// The one sentence that matters. What was not checked is said before any number.
export function headline(scan, actions) {
  if (scan.status === "failed") return "The scan failed, so the result is unknown.";
  const incomplete = scan.summary.risk.incomplete;
  const missing = scan.scanner_runs.filter((r) => !["success", "skipped"].includes(r.status)).map((r) => CATEGORY_LABEL[r.category].toLowerCase());
  const n = actions.items.length;
  const result = n ? `${incomplete ? "At least " : ""}${count(n, "fix", "fixes")} to make. Start with ${actions.items[0].package ?? actions.items[0].file_path}.`
    : actions.acknowledged + actions.false_alarms ? "No open problems." : "No known problems in what was checked.";
  return (missing.length ? `${sentence(listed(missing))} were not checked. ` : incomplete ? "Some checks did not finish. " : "") + result;
}

// "49 findings come from 3 packages and 4 files."
export function origin(actions) {
  const packages = actions.items.filter((a) => a.category === "dependency").length;
  const files = new Set(actions.items.filter((a) => a.category !== "dependency").map((a) => a.file_path)).size;
  const marked = [[actions.acknowledged, "acknowledged"], [actions.false_alarms, "false_positive"]]
    .filter(([n]) => n).map(([n, st]) => `${n} marked as “${statusLabel(st)}”`);
  return [
    actions.open_findings ? `${count(actions.open_findings, "finding")} ${actions.open_findings === 1 ? "comes" : "come"} from ${listed([packages ? count(packages, "package") : "", files ? count(files, "file") : ""].filter(Boolean))}.` : "",
    marked.length ? `Not listed: ${listed(marked)}.` : "",
  ].filter(Boolean).join(" ");
}

function riskLine(summary) {
  const r = summary.risk;
  const parts = r.parts.filter((x) => x.count && x.weight);
  const total = parts.reduce((sum, x) => sum + x.count * x.weight, 0);
  const formula = `${total} = ${parts.length ? parts.map((x) => `${x.count} ${x.severity} × ${x.weight}`).join(" + ") : "no counted findings"}`;
  const unknown = riskText(r.score, r.incomplete) === "—";
  return h("div", { class: "risk" },
    h("span", { text: unknown ? "Risk unknown" : r.incomplete ? `Risk at least ${r.score}` : `Risk ${r.score}, ${riskLevelLabel(r.level).toLowerCase()}` }),
    h("details", {}, h("summary", { text: "Why?" }),
      unknown ? h("p", { class: "small", text: "The checks that could have found problems did not run." }) : h("p", { class: "small", text: formula }),
      !unknown && total !== r.score ? h("p", { class: "small", text: `This scan keeps the score it finished with (${r.score}). The line above uses your current marks.` }) : null,
      h("p", { class: "small", text: "Levels: low 1–9, moderate 10–29, high 30–59, severe from 60." }),
      h("p", { class: "small", text: "Simple indicator for comparing your own scans, not a CVSS score." })));
}

// What changed since the previous scan. Categories that cannot be compared are named, never counted.
function sinceLine(diff) {
  if (!diff) return null;
  const to = `#/compare${qs({ base: diff.base.id, head: diff.head.id })}`;
  const left = diff.categories.filter((c) => !c.comparable).map((c) => CATEGORY_LABEL[c.category].toLowerCase());
  const { resolved, new: added, persistent } = diff.totals;
  const marked = diff.persistent.filter((f) => f.triage_status === "false_positive").length;
  return h("p", { class: "since" }, `Since scan #${diff.base.id}: `,
    left.length === diff.categories.length ? "nothing could be compared. " : [
      h("span", { class: resolved ? "delta-down" : null, text: `${resolved} resolved` }), ", ",
      h("span", { class: added ? "delta-up" : null, text: `${added} new` }), `, ${persistent} still there${marked ? ` (${marked} marked as ${marked === 1 ? "false alarm" : "false alarms"})` : ""}. `,
      left.length ? `${sentence(listed(left))} could not be compared. ` : ""],
    h("a", { href: to, text: "See the details" }));
}

export async function scanDetail(root, ctx) {
  const id = ctx.params[0];
  let scan = null, actions = null, diff = null, timer = null;
  let view = VIEWS.includes(ctx.query.get("view")) ? ctx.query.get("view") : "fix";
  const opened = new Set(), held = new Set();
  const top = h("div", {}), error = h("div", { role: "alert" }), result = h("div", {}), tabs = h("div", {}), panel = h("div", { class: "section" });

  let request = 0;
  // Resolves to false when a newer request was started meanwhile: an old answer never replaces a new one.
  async function load() {
    const mine = ++request;
    const s = await api.get(`/scans/${id}`);
    const usable = s.previous_scan_id && s.status !== "failed";
    const more = busy(s) ? [null, null] : await Promise.all([api.get(`/scans/${id}/actions`),
      usable ? api.get("/compare" + qs({ base: s.previous_scan_id, head: id })).catch(() => null) : null]);
    if (mine !== request) return false;
    [scan, [actions, diff]] = [s, more];
    return true;
  }

  onTriage(ctx.alive, async ({ inRow }) => {
    try {
      if (!(await load()) || !ctx.alive() || busy(scan)) return;     // poll() draws a running scan
    } catch (err) {
      if (ctx.alive()) mount(error, h("div", { class: "banner error", text: `Saved, but this page could not be updated. ${err.message}` }));
      return;
    }
    mount(error);
    renderResult();
    // The findings table refreshes itself. A change made in the fix list updates the numbers, but no row moves yet.
    if (view !== "all" && !(inRow && held.size)) renderPanel();
  });
  const settle = () => { if (view === "fix" && held.size) renderPanel(); };
  document.addEventListener("triage-settled", settle);

  function renderTop() {
    const again = h("button", { class: "btn primary", type: "button", text: "Scan again", onclick: async () => {
      again.disabled = true; mount(error);
      try { navigate(`/scans/${(await api.post("/scans", { target_path: scan.target_path })).id}`); } catch (err) {
        again.disabled = false;
        mount(error, h("div", { class: "banner error" }, err.code === "path_not_allowed"
          ? ["This folder was moved, or it is no longer in your project list. ", h("a", { href: `#/scans/new${qs({ path: scan.target_path })}`, text: "Add it again" })] : err.message));
      }
    } });
    const del = h("button", { class: "btn danger", type: "button", disabled: scan.status === "running", text: "Delete", onclick: async () => {
      if (!window.confirm(`Delete scan #${scan.id} and all of its findings? This cannot be undone.`)) return;
      try { await api.del(`/scans/${scan.id}`); navigate("/history"); } catch (err) { mount(error, h("div", { class: "banner error", text: err.message })); }
    } });
    const menu = h("details", { class: "menu" }, h("summary", { class: "btn", text: "Export" }), h("div", { class: "menu-list" },
      ["json", "md", "html"].map((f) => h("a", { href: `/api/scans/${scan.id}/export?format=${f}`, download: "", onclick: () => { menu.open = false; },
        text: { json: "JSON", md: "Markdown", html: "HTML" }[f] }))));
    mount(top,
      h("div", { class: "page-head" },
        h("div", {}, h("h1", { text: baseName(scan.target_path) }),
          h("p", { class: "sub small scan-meta", text: [`Scan #${scan.id}`, fmtTime(scan.started_at ?? scan.created_at),
            scan.status === "running" ? since(scan.started_at) : fmtDuration(scan.elapsed_ms), scan.label ? `Label: ${scan.label}` : null].filter(Boolean).join(" · ") }),
          h("p", { class: "sub small mono", text: scan.target_path })),
        h("div", { class: "row" }, busy(scan) ? null : [again,
          scan.previous_scan_id && scan.status !== "failed" ? h("a", { class: "btn", href: `#/compare${qs({ base: scan.previous_scan_id, head: scan.id })}`, text: "Compare" }) : null,
          menu], del)));
  }

  function renderResult() {
    const runs = scan.scanner_runs.map((r) => ({ ...r, reason: r.skip_reason }));
    const missing = runs.filter((r) => !["success", "skipped"].includes(r.status));
    mount(result,
      h("p", { class: "headline" + (scan.summary.risk.incomplete ? " warn" : ""), text: headline(scan, actions) }),
      missing.length ? h("div", { class: "banner", role: "alert" }, missing.map((r) => h("p", { text: `${notChecked(r)}.` })),
        h("p", { text: "This part of the result is unknown, not clean." })) : null,
      h("div", { class: "facts" }, h("p", { text: origin(actions) }), riskLine(scan.summary)),
      runs.filter((r) => r.status === "skipped").map((r) => h("p", { class: "sub small", text: `${notChecked(r)}.` })),
      sinceLine(diff));
    const tab = (key, label, n) => h("button", { class: "tab", type: "button", role: "tab", "aria-selected": String(view === key),
      onclick: () => { view = key; setQuery({ view: key === "fix" ? "" : key }); renderResult(); renderPanel(); tabs.querySelector?.('[aria-selected="true"]')?.focus(); } },
      label, n === undefined ? null : h("span", { class: "count", text: String(n) }));
    mount(tabs, h("div", { class: "tabs section", role: "tablist", "aria-label": "Result" }, tab("fix", "Fix list", actions.items.length),
      tab("all", "All findings", scan.summary.total - scan.summary.false_positives), tab("details", "Scan details")));
  }

  function renderPanel() {
    moveUndoToMessage();
    held.clear();
    if (view === "fix") mount(panel, fixList(scan, actions, opened, held));
    else if (view === "all") mount(panel, findingsPanel(scan, parseHash().query));
    else mount(panel, progressPanel(scan),
      h("div", { class: "grid grid-3 section" }, riskCard(scan.summary), categoryCards(scan.summary)),
      h("div", { class: "card section" }, h("h3", { text: "Severity distribution" }), severityBar(scan.summary.by_severity)));
  }

  function render() {
    renderTop();
    if (busy(scan)) {
      mount(result, h("p", { class: "headline", role: "status", text: scan.status === "queued" ? "Waiting to start…" : "Scan in progress…" }));
      mount(panel, progressPanel(scan));
    } else { renderResult(); renderPanel(); }
  }

  async function poll() {
    if (!ctx.alive()) return;
    let wait = 1000;
    try {
      await load();
      if (!ctx.alive()) return;
      render();
      if (!busy(scan)) return;
    } catch { wait = 2000; }
    timer = setTimeout(poll, wait);
  }

  await load();
  mount(root, top, error, result, tabs, panel);
  render();
  if (busy(scan)) timer = setTimeout(poll, 1000);
  return () => { clearTimeout(timer); document.removeEventListener("triage-settled", settle); };
}

export async function findingPage(root, ctx) {
  const f = await api.get(`/findings/${ctx.params[0]}`);
  mount(root,
    h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Finding detail" }),
      h("p", { class: "sub" }, h("a", { href: `#/scans/${f.scan_id}`, text: `← Back to scan #${f.scan_id}` })))),
    h("div", { class: "card" }, findingDetail(f.id).node));
}
