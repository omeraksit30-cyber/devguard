// Start page: one line per project, the most serious first (the server sorts).
import { api } from "../api.js";
import { severityBar } from "../charts.js";
import { SEVERITIES, TOOL_LABEL, copyBox, fmtWhen, h, mount } from "../dom.js";
import { navigate } from "../router.js";
import { notChecked } from "./components.js";
import { onTriage } from "./triage.js";

const busy = (scan) => scan && ["queued", "running"].includes(scan.status);

// Headline and details of a project. Missing data is said first and never looks like a clean result.
export function describe(p) {
  const scan = p.latest_scan;
  if (!scan) return { title: "Not scanned yet", details: [], when: null, showBar: false };
  if (busy(scan)) return { title: "Scan in progress…", details: [], when: null, showBar: false };
  const when = `Scanned ${fmtWhen(scan.started_at ?? scan.created_at)}`;
  const triaged = p.fix_count === 0 && scan.findings_total > 0 ? "All problems are marked as “Known, fix later” or “False alarm”" : "";
  const fixes = p.fix_count ? `${p.fix_count} ${p.fix_count === 1 ? "thing" : "things"} to fix` : "";
  const title = scan.status === "failed" ? "Scan failed, result unknown"
    : scan.incomplete ? (fixes ? `Incomplete scan, at least ${fixes}` : "Incomplete scan")
      : fixes || (triaged ? "No open problems" : "No known problems in what was checked");
  const showBar = scan.status !== "failed" && Boolean(p.by_severity);
  return { title, warn: scan.incomplete, details: [...p.not_checked.map(notChecked), triaged].filter(Boolean), when, showBar };
}

function projectRow(p, { error, reload }) {
  const { title, warn, details, when, showBar } = describe(p);
  const scan = p.latest_scan;
  const scanBtn = p.can_scan && !busy(scan) ? h("button", { class: "btn", type: "button", text: scan ? "Scan again" : "Scan",
    "aria-label": `${scan ? "Scan again" : "Scan"}: ${p.name}`, onclick: () => startScan(p, scanBtn, error) }) : null;
  const remove = p.id ? h("button", { class: "linklike small", type: "button", text: "Remove", "aria-label": `Remove ${p.name} from the list`,
    onclick: async () => {
      if (!window.confirm(`Remove ${p.name} from the list? Its past scans are kept. Nothing is deleted from the folder.`)) return;
      try { await api.del(`/projects/${p.id}`); reload(); } catch (err) { showError(error, err); }
    } }) : null;
  return h("li", { class: "project card" + (warn ? " warn" : "") },
    h("div", { class: "project-id" }, h("h3", {}, scan ? h("a", { href: `#/scans/${scan.id}`, text: p.name }) : p.name), h("p", { class: "sub small mono", title: p.path, text: p.display_path })),
    h("div", { class: "project-state" }, h("p", { class: "project-title" + (warn ? " warn" : ""), text: title }),
      details.map((d) => h("p", { class: "sub small", text: d })),
      showBar ? severityBar(p.by_severity, { small: true }) : null,
      when ? h("p", { class: "sub small", text: when }) : null,
      p.can_scan ? null : h("p", { class: "sub small", text: p.id ? "This folder was moved or deleted." : "To scan this folder again, add it as a project." })),
    h("div", { class: "row project-actions" }, remove, scanBtn,
      p.can_scan || p.id ? null : h("a", { class: "btn", href: `#/scans/new?path=${encodeURIComponent(p.path)}`, text: "Add project" }),
      scan ? h("a", { class: "btn", href: `#/scans/${scan.id}`, "aria-label": `Open the latest scan of ${p.name}`, text: "Open" }) : null));
}

const showError = (box, err) => { mount(box, h("div", { class: "banner error", text: err.message })); box.scrollIntoView?.({ block: "center" }); };

async function startScan(project, button, error) {
  button.disabled = true;
  mount(error);
  try {
    const scan = await api.post("/scans", { target_path: project.path });
    navigate(`/scans/${scan.id}`);
  } catch (err) { showError(error, err); button.disabled = false; }
}

function toolWarning(tools) {
  const missing = tools.filter((t) => !t.installed);
  if (!missing.length) return null;
  const affected = { trivy: "packages and configuration files", gitleaks: "passwords and keys" };
  return h("div", { class: "banner", role: "alert" }, missing.map((t) => h("div", {},
    h("p", { text: `${TOOL_LABEL[t.name]} is not installed, so ${affected[t.name]} cannot be checked. Install it with:` }),
    copyBox(t.install_hint))));
}

const toolLine = (tools) => (tools.every((t) => t.installed)
  ? h("p", { class: "small muted section", text: `Scanners on this computer: ${tools.map((t) => `${TOOL_LABEL[t.name]} ${t.version ?? "(version unknown)"}`).join(", ")}.` }) : null);

function firstRun(samples, error) {
  const sample = samples.find((p) => p.can_scan && p.name === "vulnerable-app");
  const sampleBtn = sample ? h("button", { class: "btn", type: "button", text: "Try it with a sample project", onclick: () => startScan(sample, sampleBtn, error) }) : null;
  return h("section", { class: "card first-run" },
    h("h2", { text: "Check a project for vulnerable packages, leaked passwords and keys, and risky configuration files" }),
    h("p", { text: "Everything runs on this computer. Your code is not uploaded." }),
    h("div", { class: "row" }, h("a", { class: "btn primary", href: "#/scans/new?add=1", text: "Add your project" }), sampleBtn));
}

export async function projects(root, ctx) {
  const [tools, data] = await Promise.all([api.get("/system/tools"), api.get("/projects")]);
  const samples = data.items.filter((p) => p.source === "sample");
  // Folders that are known only from old scans, e.g. after "Remove".
  const past = data.items.filter((p) => p.source === "history" && !p.can_scan);
  const own = data.items.filter((p) => !samples.includes(p) && !past.includes(p));
  const error = h("div", { role: "alert" });
  const list = (items) => h("ul", { class: "projects" }, items.map((p) => projectRow(p, { error, reload: ctx.reload })));
  const folded = (title, items) => (items.length ? h("details", { class: "section" }, h("summary", { text: `${title} (${items.length})` }), list(items)) : null);

  mount(root,
    h("div", { class: "page-head" }, h("h1", { text: "Projects" }),
      own.length ? h("a", { class: "btn", href: "#/scans/new?add=1", text: "Add project" }) : null),
    toolWarning(tools), error,
    own.length ? list(own) : firstRun(samples, error),
    folded("Sample projects", samples), folded("Past projects", past),
    toolLine(tools));
  onTriage(ctx.alive, ctx.reload);

  // While a scan runs, look for its result. The page is redrawn only when a scan changed state.
  const states = (items) => items.map((p) => `${p.path}:${p.latest_scan?.id}:${p.latest_scan?.status}`).sort().join("|");
  if (!data.items.some((p) => busy(p.latest_scan))) return undefined;
  let timer = setTimeout(async function poll() {
    let next = null;
    try { next = (await api.get("/projects")).items; } catch { /* try again */ }
    if (!ctx.alive()) return;
    if (next && states(next) !== states(data.items)) ctx.reload(); else timer = setTimeout(poll, 3000);
  }, 3000);
  return () => clearTimeout(timer);
}
