import { api, qs } from "../api.js";
import { severityBar } from "../charts.js";
import { CATEGORIES, CATEGORY_LABEL, SCANNER_LABEL, SEVERITIES, TOOL_LABEL, baseName, fmtDuration, fmtTime, h, mount, statusBadge, table } from "../dom.js";
import { navigate, parseHash, setQuery } from "../router.js";
import { categoryCards, findingDetail, riskCard } from "./components.js";
import { findingsPanel } from "./findings.js";
import { fixList } from "./fixlist.js";
import { moveUndoToMessage, onTriage } from "./triage.js";

const VIEWS = ["fix", "all", "details"];
const busy = (s) => s.status === "queued" || s.status === "running";
const count = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;
const listed = (words) => (words.length < 2 ? words.join("") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);
const sentence = (x) => x.charAt(0).toUpperCase() + x.slice(1);
const withPeriod = (s) => (!s ? "" : /[.!?]$/.test(s) ? s : `${s}.`);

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

export function headline(scan, actions) {
  if (scan.status === "failed") return "The scan failed, so the result is unknown.";
  const incomplete = scan.summary.risk.incomplete;
  const missing = scan.scanner_runs.filter((r) => !["success", "skipped"].includes(r.status)).length;
  const n = actions.items.length;
  if (!incomplete) {
    return n ? `${count(n, "thing")} to fix`
      : actions.acknowledged + actions.false_alarms ? "No open problems." : "No known problems in what was checked.";
  }
  const part = missing === 1 ? "One part was not checked." : missing > 1 ? `${missing} parts were not checked.` : "Some checks did not finish.";
  const first = n ? `At least ${count(n, "thing")} to fix.`
    : actions.acknowledged + actions.false_alarms ? "No open problems in what was checked." : "No problems found in what was checked.";
  return `${first} ${part}`;
}

function uncheckedWhy(run) {
  if (!run) return "The check did not run.";
  return {
    not_installed: `${TOOL_LABEL[run.scanner] ?? run.scanner} was not installed.`,
    timeout: "The check took too long.",
    failed: "The check failed.",
  }[run.status] ?? "The check did not finish.";
}

// Three area boxes: Packages, Passwords and keys, Configuration files.
export function areaStates(scan, actions, findings, diff) {
  const runsByCat = Object.fromEntries(scan.scanner_runs.map((r) => [r.category, r]));
  return CATEGORIES.map((category) => {
    const label = CATEGORY_LABEL[category];
    const run = runsByCat[category] ?? { ...(scan.summary.by_category[category] ?? {}), category };
    if (run.status === "skipped") {
      const reason = withPeriod((run.skip_reason || run.reason || "Nothing to check in this folder").trim());
      return { category, label, tone: "neutral", value: "Nothing to check", note: reason };
    }
    if (run.status !== "success") {
      return {
        category, label, tone: "warn", value: "Not checked",
        note: `We do not know if there are any problems here. ${uncheckedWhy(run)}`,
      };
    }
    const inCat = findings.filter((f) => f.category === category);
    const counted = inCat.filter((f) => f.triage_status !== "false_positive");
    const falseAlarms = inCat.length - counted.length;
    const problems = counted.length;
    if (problems === 0) {
      const diffCat = !diff?.targets_differ ? diff?.categories.find((c) => c.category === category) : null;
      const resolvedHere = diffCat?.comparable
        ? diff.resolved.filter((f) => f.category === category && f.triage_status !== "false_positive").length
        : 0;
      if (diffCat?.comparable && resolvedHere > 0) {
        return {
          category, label, tone: "ok", value: "All fixed",
          note: `${count(resolvedHere, "problem")} ${resolvedHere === 1 ? "is" : "are"} gone`,
        };
      }
      return {
        category, label, tone: "normal", value: "No problems found",
        note: falseAlarms ? `${count(falseAlarms, "false alarm")} hidden` : "Nothing to fix here",
      };
    }
    let note;
    if (category === "dependency") {
      const depActions = actions.items.filter((a) => a.category === "dependency");
      const covered = depActions.reduce((s, a) => s + a.finding_count, 0) === problems;
      const allFixable = covered && depActions.length > 0 && depActions.every((a) => a.unfixed_count === 0);
      if (allFixable) {
        const u = depActions.length;
        note = u === 1 ? (problems === 1 ? "1 update fixes it" : "1 update fixes all of them") : `${u} updates fix all of them`;
      } else {
        const pkgs = new Set(counted.map((f) => f.direct_parent || (f.package_name ? `${f.package_name}@${f.installed_version}` : f.affected_target))).size;
        note = `in ${count(pkgs, "package")}`;
      }
    } else {
      const files = new Set(counted.map((f) => f.file_path || f.affected_target)).size;
      note = `in ${count(files, "file")}`;
    }
    return { category, label, tone: "normal", value: count(problems, "problem"), note };
  });
}

export function countedSeverities(findings) {
  const out = Object.fromEntries(SEVERITIES.map((s) => [s, 0]));
  for (const f of findings) if (f.triage_status !== "false_positive") out[f.severity] = (out[f.severity] ?? 0) + 1;
  return out;
}

// What changed since the previous scan. Green only when some are resolved, none are new, and every area could be compared.
export function rescanState(diff, actions) {
  if (!diff) return null;
  const href = `#/compare${qs({ base: diff.base.id, head: diff.head.id })}`;
  const { resolved, new: added, persistent } = diff.totals;
  const n = actions.items.length;
  if (diff.fully_comparable && !diff.targets_differ && resolved > 0 && added === 0) {
    const leftText = n ? `${count(n, "thing")} ${n === 1 ? "is" : "are"} left.`
      : actions.acknowledged ? "No open problems left." : "Nothing left to fix.";
    return {
      tone: "ok",
      title: `It worked: ${count(resolved, "problem")} ${resolved === 1 ? "is" : "are"} fixed`,
      detail: `No new problems since scan #${diff.base.id}. ${leftText}`,
      href,
    };
  }
  const left = diff.categories.filter((c) => !c.comparable).map((c) => CATEGORY_LABEL[c.category].toLowerCase());
  if (left.length === diff.categories.length) {
    return { tone: "info", title: null, detail: `Since scan #${diff.base.id}: nothing could be compared.`, href };
  }
  const marked = diff.persistent.filter((f) => f.triage_status === "false_positive").length;
  const markNote = marked ? ` (${marked} marked as ${marked === 1 ? "false alarm" : "false alarms"})` : "";
  const missingNote = left.length ? ` ${sentence(listed(left))} could not be compared.` : "";
  return {
    tone: "info",
    title: null,
    detail: `Since scan #${diff.base.id}: ${resolved} fixed, ${added} new, ${persistent} still there${markNote}.${missingNote}`,
    href,
  };
}

function rescanBanner(diff, actions) {
  const state = rescanState(diff, actions);
  if (!state) return null;
  const link = h("a", { href: state.href, text: "See the details" });
  return state.tone === "ok"
    ? h("div", { class: "banner ok since", role: "status" }, h("strong", { text: state.title }), h("p", {}, `${state.detail} `, link))
    : h("div", { class: "banner info since" }, h("p", {}, `${state.detail} `, link));
}

async function loadAllFindings(scanId) {
  const out = [];
  for (;;) {
    const page = await api.get(`/scans/${scanId}/findings` + qs({ triage: "all", limit: 2000, offset: out.length }));
    out.push(...page.items);
    if (!page.items.length || out.length >= page.total) return out;
  }
}

export async function scanDetail(root, ctx) {
  const id = ctx.params[0];
  let scan = null, actions = null, diff = null, findings = [], timer = null;
  let view = VIEWS.includes(ctx.query.get("view")) ? ctx.query.get("view") : "fix";
  const opened = new Set(), held = new Set();
  const top = h("div", {}), error = h("div", { role: "alert" }), result = h("div", {}), tabs = h("div", {}), panel = h("div", { class: "section" });

  let request = 0;
  // Resolves to false when a newer request was started meanwhile: an old answer never replaces a new one.
  async function load() {
    const mine = ++request;
    const s = await api.get(`/scans/${id}`);
    const usable = s.previous_scan_id && s.status !== "failed";
    const more = busy(s) ? [null, null, []] : await Promise.all([api.get(`/scans/${id}/actions`),
      usable ? api.get("/compare" + qs({ base: s.previous_scan_id, head: id })).catch(() => null) : null,
      loadAllFindings(id)]);
    if (mine !== request) return false;
    [scan, [actions, diff, findings]] = [s, more];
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
  const closeMenus = (ev) => { root.querySelectorAll("details.menu[open]").forEach((m) => { if (!m.contains(ev.target)) m.open = false; }); };
  document.addEventListener("click", closeMenus);

  function renderTop() {
    const again = h("button", { class: "btn primary", type: "button", text: "Scan again", onclick: async () => {
      again.disabled = true; mount(error);
      try { navigate(`/scans/${(await api.post("/scans", { target_path: scan.target_path })).id}`); } catch (err) {
        again.disabled = false;
        mount(error, h("div", { class: "banner error" }, err.code === "path_not_allowed"
          ? ["This folder was moved, or it is no longer in your project list. ", h("a", { href: `#/scans/new${qs({ path: scan.target_path })}`, text: "Add it again" })] : err.message));
      }
    } });
    const summary = h("summary", { class: "btn", text: "More" });
    const del = h("button", { class: "danger", type: "button", disabled: scan.status === "running", text: "Delete", onclick: async () => {
      menu.open = false;
      if (!window.confirm(`Delete scan #${scan.id} and all of its findings? This cannot be undone.`)) return;
      try { await api.del(`/scans/${scan.id}`); navigate("/history"); } catch (err) { mount(error, h("div", { class: "banner error", text: err.message })); }
    } });
    const list = h("div", { class: "menu-list" },
      !busy(scan) && scan.previous_scan_id && scan.status !== "failed"
        ? h("a", { href: `#/compare${qs({ base: scan.previous_scan_id, head: scan.id })}`, onclick: () => { menu.open = false; }, text: "Compare" }) : null,
      !busy(scan) ? ["json", "md", "html"].map((f) => h("a", { href: `/api/scans/${scan.id}/export?format=${f}`, download: "",
        onclick: () => { menu.open = false; }, text: `Export ${{ json: "JSON", md: "Markdown", html: "HTML" }[f]}` })) : null,
      !busy(scan) ? h("hr", { class: "menu-sep", "aria-hidden": "true" }) : null,
      del);
    const menu = h("details", { class: "menu", onkeydown: (ev) => {
      if (ev.key === "Escape" && menu.open) {
        ev.preventDefault(); ev.stopPropagation(); menu.open = false; summary.focus(); return;
      }
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(ev.key)) return;
      const items = [...list.querySelectorAll("a, button:not(:disabled)")];
      if (!items.length) return;
      if (!menu.open) {
        if (ev.key !== "ArrowDown") return;
        ev.preventDefault(); menu.open = true; items[0].focus(); return;
      }
      ev.preventDefault();
      const at = items.indexOf(document.activeElement);
      const next = ev.key === "Home" ? 0 : ev.key === "End" ? items.length - 1
        : at < 0 ? (ev.key === "ArrowUp" ? items.length - 1 : 0) : (at + (ev.key === "ArrowUp" ? -1 : 1) + items.length) % items.length;
      items[next].focus();
    } }, summary, list);
    mount(top,
      h("div", { class: "page-head" },
        h("div", {}, h("h1", { text: baseName(scan.target_path) }),
          h("p", { class: "sub small scan-meta", text: [`Scan #${scan.id}`, fmtTime(scan.started_at ?? scan.created_at),
            scan.status === "running" ? since(scan.started_at) : fmtDuration(scan.elapsed_ms), scan.label ? `Label: ${scan.label}` : null].filter(Boolean).join(" · ") }),
          h("p", { class: "sub small mono", text: scan.target_path })),
        h("div", { class: "row" }, busy(scan) ? null : again, menu)));
  }

  function renderResult() {
    const areas = areaStates(scan, actions, findings, diff);
    const bySev = countedSeverities(findings);
    const incomplete = scan.summary.risk.incomplete;
    mount(result,
      rescanBanner(diff, actions),
      h("p", { class: "headline" + (scan.status === "failed" ? " warn" : ""), text: headline(scan, actions) }),
      h("div", { class: "grid grid-3 areas" }, areas.map((a) => h("div", {
        class: "card area-card" + (a.tone === "warn" ? " warn" : a.tone === "neutral" ? " neutral" : ""),
        "data-area": a.category,
      },
        h("div", { class: "area-label", text: a.label }),
        h("div", { class: "area-value" + (a.tone === "ok" ? " ok" : ""), text: a.value }),
        h("p", { class: "area-note", text: a.note })))),
      scan.status === "failed" ? null : h("div", { class: "card severity-box" },
        incomplete
          ? h("div", { class: "severity-row" }, severityBar(bySev), h("p", { class: "small severity-note", text: "Covers only the checked parts." }))
          : severityBar(bySev)));
    const tab = (key, label, n) => h("button", { class: "tab", type: "button", role: "tab", "aria-selected": String(view === key),
      onclick: () => { view = key; setQuery({ view: key === "fix" ? "" : key }); renderResult(); renderPanel(); tabs.querySelector?.('[aria-selected="true"]')?.focus(); } },
      label, n === undefined ? null : h("span", { class: "count", text: String(n) }));
    mount(tabs, h("div", { class: "tabs", role: "tablist", "aria-label": "Result" }, tab("fix", "Fix list", actions.items.length),
      tab("all", "All findings", scan.summary.total - scan.summary.false_positives), tab("details", "Scan details")));
  }

  function renderPanel() {
    moveUndoToMessage();
    held.clear();
    if (view === "fix") mount(panel, fixList(scan, actions, opened, held, findings));
    else if (view === "all") mount(panel, findingsPanel(scan, parseHash().query));
    else mount(panel, progressPanel(scan),
      h("div", { class: "grid grid-3 section" }, riskCard(scan.summary), categoryCards(scan.summary)),
      h("div", { class: "card section" }, h("h3", { text: "Severity distribution" }), severityBar(countedSeverities(findings))));
  }

  function render() {
    renderTop();
    if (busy(scan)) {
      mount(result, h("p", { class: "headline", role: "status", text: scan.status === "queued" ? "Waiting to start…" : "Scan in progress…" }));
      mount(tabs);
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
  return () => {
    clearTimeout(timer);
    document.removeEventListener("triage-settled", settle);
    document.removeEventListener("click", closeMenus);
  };
}

export async function findingPage(root, ctx) {
  const f = await api.get(`/findings/${ctx.params[0]}`);
  mount(root,
    h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Finding detail" }),
      h("p", { class: "sub" }, h("a", { href: `#/scans/${f.scan_id}`, text: `← Back to scan #${f.scan_id}` })))),
    h("div", { class: "card" }, findingDetail(f.id).node));
}
