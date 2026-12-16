// The open findings as the few things to do. Grouping, order and commands come from the server.
import { api, qs } from "../api.js";
import { copyBox, errorBox, h, loading, mount, severityBadge } from "../dom.js";
import { openFindingDrawer } from "./components.js";
import { mark } from "./triage.js";

const count = (n, one, many = one + "s") => `${n} ${n === 1 ? one : many}`;

// Title and notes of one fix. The command is never put together here: package names come from the scanned project.
export function describeFix(a) {
  if (a.category === "secret") {
    return { title: `Remove ${count(a.finding_count, "possible secret")} from ${a.file_path}`,
      notes: ["Remove the value, rotate it at the provider, load it from the environment."] };
  }
  if (a.category === "config") {
    return { title: `Change ${count(a.finding_count, "risky setting")} in ${a.file_path}`,
      notes: ["The findings explain what to change and why."] };
  }
  const name = `${a.package} ${a.installed_version}`;
  const noFix = a.unfixed_count === a.finding_count;
  const folder = (a.file_path ?? "").split("/").slice(0, -1).join("/");
  const via = a.via_packages.join(", ");
  return {
    title: noFix ? `No fix is published yet for ${name}`
      : a.target_version ? `Update ${name} to ${a.target_version} or newer` : `Update ${name} to its newest compatible version`,
    notes: [
      noFix ? "Consider replacing it, or check again later." : a.command ? null : "Update it with your package manager.",
      a.major_change ? "This is a new major version: read its release notes before updating." : null,
      folder && !noFix ? `Do this in the folder ${folder}.` : null,
      via ? (noFix ? `Found in packages it brings in: ${via}` : `Also covers ${via}`) : null,
      !noFix && a.unfixed_count ? `${count(a.unfixed_count, "finding")} of this package ${a.unfixed_count === 1 ? "has" : "have"} no published fix yet.` : null,
    ].filter(Boolean),
  };
}

// opened: keys of the expanded fixes, kept by the caller so that a refresh does not close them.
export function fixList(scan, actions, opened) {
  const all = actions.items.flatMap((a) => a.finding_ids);
  let open = null;   // the open findings by id, loaded once when the first fix is expanded
  const load = () => (open ??= (async () => {
    const byId = new Map();
    for (;;) {
      const page = await api.get(`/scans/${scan.id}/findings` + qs({ triage: "open", limit: 2000, offset: byId.size }));
      page.items.forEach((f) => byId.set(f.id, f));
      if (!page.items.length || byId.size >= page.total) return byId;
    }
  })());

  function findingsOf(a) {
    const box = h("div", {});
    const show = async () => {
      mount(box, loading());
      try {
        const byId = await load();
        mount(box, h("ul", { class: "fix-findings" }, a.finding_ids.map((id) => byId.get(id)).filter(Boolean).map((f) => h("li", {},
          severityBadge(f.severity),
          h("span", {}, h("button", { class: "linklike", type: "button", text: f.title, onclick: () => openFindingDrawer(f.id, all) }),
            h("span", { class: "finding-id mono", text: `${f.rule_or_vulnerability_id} · ${f.affected_target}` }))))));
      } catch (err) { open = null; mount(box, errorBox(err, show)); }
    };
    const summary = h("summary", { text: opened.has(a.key) ? "Hide findings" : "Show findings" });
    const details = h("details", { open: opened.has(a.key), ontoggle: () => {
      summary.textContent = details.open ? "Hide findings" : "Show findings";
      if (details.open) { opened.add(a.key); if (!box.firstChild) show(); } else opened.delete(a.key);
    } }, summary, box);
    if (opened.has(a.key)) show();
    return details;
  }

  // For files only: sample values and settings are often fine on purpose, a known vulnerability is not.
  function falseAlarms(a) {
    const n = a.finding_ids.length;
    const text = n === 1 ? "Mark as false alarm" : `Mark ${n === 2 ? "both" : `all ${n}`} as false alarms`;
    const error = h("span", { class: "small fail", role: "alert" });
    const button = h("button", { class: "btn small", type: "button", text, "aria-label": `${text}: ${a.file_path}`, onclick: async () => {
      button.disabled = true;
      mount(error);
      try { await mark(scan.id, a.finding_ids, "false_positive"); } catch (err) {
        button.disabled = false;
        mount(error, `Not saved. ${err.message}`);
      }
    } });
    return h("div", { class: "row" }, button, error);
  }

  if (!actions.items.length) {
    return h("p", { class: "state", text: scan.status === "failed" ? "The scan failed, so there is no fix list."
      : scan.summary.risk.incomplete ? "Nothing to fix in the parts that were checked. The rest is unknown." : "Nothing to fix in what was checked." });
  }
  return h("div", {},
    h("ol", { class: "fixes" }, actions.items.map((a) => {
      const { title, notes } = describeFix(a);
      return h("li", { class: "fix" }, h("div", {}, severityBadge(a.severity)),
        h("div", { class: "fix-body" }, h("h3", { text: title }), a.command ? copyBox(a.command) : null,
          notes.map((n) => h("p", { class: "sub small", text: n })),
          a.category === "dependency" ? null : falseAlarms(a), findingsOf(a)),
        h("div", { class: "small muted fix-count", text: count(a.finding_count, "finding") }));
    })),
    h("p", { class: "section", text: "After fixing, scan again to confirm." }));
}
