// DOM helpers. Dynamic text is always inserted with textContent / createTextNode —
// never innerHTML — so scanner output cannot inject markup.
const SVG_NS = "http://www.w3.org/2000/svg";

function build(node, attrs, children) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.setAttribute("class", v);
    else if (k === "text") node.textContent = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked" || k === "disabled" || k === "selected") node[k] = v;
    else node.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}

export const h = (tag, attrs, ...children) => build(document.createElement(tag), attrs, children);
export const s = (tag, attrs, ...children) => build(document.createElementNS(SVG_NS, tag), attrs, children);
export const mount = (node, ...children) => { node.replaceChildren(...children.flat(Infinity).filter(Boolean)); return node; };

export const SEVERITIES = ["critical", "high", "medium", "low", "informational"];
export const CATEGORIES = ["dependency", "secret", "config"];
export const CATEGORY_LABEL = { dependency: "Packages", secret: "Passwords and keys", config: "Configuration files" };
export const SCANNER_LABEL = { "trivy-dependency": "Trivy (packages)", gitleaks: "Gitleaks (passwords and keys)", "trivy-config": "Trivy (configuration files)" };
export const TOOL_LABEL = { trivy: "Trivy", gitleaks: "Gitleaks", "trivy-dependency": "Trivy", "trivy-config": "Trivy" };
const cap = (x) => x.charAt(0).toUpperCase() + x.slice(1);

const STATUS = {
  success: ["Success", "st-ok"], completed: ["Completed", "st-ok"], passed: ["Passed", "st-ok"],
  partial: ["Partial", "st-warn"], skipped: ["Skipped", "st-neutral"], pending: ["Pending", "st-neutral"],
  queued: ["Queued", "st-neutral"], running: ["Running", "st-busy"],
  failed: ["Failed", "st-bad"], timeout: ["Timed out", "st-bad"], not_installed: ["Not installed", "st-bad"], error: ["Error", "st-bad"],
  open: ["Open", "st-neutral"], acknowledged: ["Known, fix later", "st-ok"], false_positive: ["False alarm", "st-warn"],
};
export const statusLabel = (st) => (STATUS[st] ?? [cap(String(st))])[0];
export const statusBadge = (st) => h("span", { class: "badge " + (STATUS[st]?.[1] ?? "st-neutral"), text: statusLabel(st) });
export const severityBadge = (sev) => h("span", { class: "badge sev-" + sev, text: cap(sev) });
export const riskLevelLabel = (lvl) => (lvl ? cap(lvl) : "—");
// An incomplete scan (partial or failed) with a score of 0 has no meaningful score: the scanners
// that would have contributed did not run. Show a dash, never a "0" that reads as "clean".
export const isIncomplete = (scan) => scan.incomplete ?? ["partial", "failed"].includes(scan.status);
export const riskText = (score, incomplete) => (score === null || score === undefined || (incomplete && score === 0) ? "—" : String(score));

// Dates are written the same way in every browser language, like the rest of the interface.
export function fmtTime(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : d.toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "short" });
}
// "today 14:20", otherwise the full date.
export function fmtWhen(iso) {
  const d = new Date(iso);
  return d.toDateString() === new Date().toDateString() ? `today ${d.toLocaleTimeString("en-GB", { timeStyle: "short" })}` : fmtTime(iso);
}
export const fmtDuration = (ms) => (ms === null || ms === undefined ? "—" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
export const baseName = (p) => (p || "").split(/[\\/]/).filter(Boolean).pop() || p;  // "/" or Windows "\\"

export const loading = (text = "Loading…") => h("p", { class: "state", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), text);
export const empty = (title, text, action) => h("div", { class: "state" }, h("strong", { text: title }), text, action ? h("p", {}, action) : null);
export const errorBox = (err, retry) => h("div", { class: "state error", role: "alert" },
  h("strong", { text: "Something went wrong" }), err?.message ?? String(err),
  retry ? h("p", {}, h("button", { class: "btn", onclick: retry, text: "Try again" })) : null);

// Text to copy with its button. When the browser refuses, say so and select the text for Cmd/Ctrl + C.
export function copyBox(text, shown = text) {
  const code = h("code", { class: "mono command", title: text, text: shown });
  const message = h("span", { class: "small fail", role: "status" });
  const button = h("button", { class: "btn small", type: "button", text: "Copy", onclick: async () => {
    mount(message);
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied";
      setTimeout(() => { button.textContent = "Copy"; }, 2000);
    } catch {
      code.textContent = text;
      window.getSelection()?.selectAllChildren(code);
      mount(message, "Could not copy. The text is selected: press Cmd + C or Ctrl + C.");
    }
  } });
  return h("span", { class: "row" }, code, button, message);
}

export function incompleteBadge(risk) {
  return risk?.incomplete ? h("span", { class: "badge st-warn", text: `Incomplete — ${risk.scanners_not_run} scanner(s) did not run` }) : null;
}

// headers: plain text, {num: text} for a right-aligned number column, or a ready-made <th>.
const headerCell = (x) => (typeof x === "string" ? h("th", { scope: "col", text: x })
  : x instanceof Node ? x : h("th", { scope: "col", class: "num", text: x.num }));

export function table(headers, rows, caption) {
  return h("div", { class: "table-wrap" }, h("table", {},
    caption ? h("caption", { class: "small muted", text: caption }) : null,
    h("thead", {}, h("tr", {}, headers.map(headerCell))),
    h("tbody", {}, rows)));
}

// Only https:// links are clickable; anything else is shown as plain text.
export function safeLink(url) {
  if (typeof url === "string" && url.startsWith("https://")) {
    return h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: url });
  }
  return url ? h("span", { class: "mono", text: url }) : "—";
}
