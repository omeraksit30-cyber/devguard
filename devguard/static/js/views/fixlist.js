// The open findings as the few things to do. Grouping, order and commands come from the server.
import { api, qs } from "../api.js";
import { copyBox, errorBox, h, loading, mount, severityBadge } from "../dom.js";
import { count, describeFix, openFindingDrawer } from "./components.js";
import { mark } from "./triage.js";

// opened: keys of the expanded fixes, kept by the caller so that a refresh does not close them.
// held: keys of the rows that were just marked. They stay in place until their Undo is over, otherwise the
// next row would move under the mouse and the second click of a double click would mark it too.
export function fixList(scan, actions, opened, held) {
  const all = actions.items.flatMap((a) => a.finding_ids);
  let open = null;   // the findings by id, loaded once when the first fix is expanded
  const load = () => (open ??= (async () => {
    const byId = new Map();
    for (;;) {
      const page = await api.get(`/scans/${scan.id}/findings` + qs({ triage: "all", limit: 2000, offset: byId.size }));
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
    const done = h("span", { class: "marked", role: "status" }), undo = h("span", {});
    const button = h("button", { class: "btn small", type: "button", text, "aria-label": `${text}: ${a.file_path}`, onclick: async () => {
      button.disabled = true;
      mount(error);
      held.add(a.key);
      try { await mark(scan.id, a.finding_ids, "false_positive", { row }); } catch (err) {
        row.reset();
        mount(error, `Not saved. ${err.message}`);
      }
    } });
    // The hidden button keeps its place, so the Undo next to it is never under the mouse that marked the row.
    const line = h("div", { class: "row" }, h("span", { class: "mark" }, button, done), undo, error);
    const row = {
      get isConnected() { return line.isConnected; },
      done() {
        line.closest(".fix")?.classList.add("is-marked");
        mount(done, "Marked as false alarm");
      },
      offer(undoButton, problem) {
        mount(undo, undoButton);
        mount(error, problem);
      },
      reset() {
        held.delete(a.key);
        line.closest(".fix")?.classList.remove("is-marked");
        button.disabled = false;
        mount(done); mount(undo); mount(error);
      },
    };
    return line;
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
