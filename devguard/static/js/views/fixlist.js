// The open findings as the few things to do. Grouping, order and commands come from the server.
import { api, qs } from "../api.js";
import { copyBox, errorBox, h, loading, mount, severityBadge } from "../dom.js";
import { count, describeFix, openFindingDrawer } from "./components.js";
import { mark } from "./triage.js";

function whyOf(a) {
  if (a.category === "secret") {
    return a.finding_count === 1 ? "It looks like a real password or key." : "They look like real passwords or keys.";
  }
  if (a.category === "config") {
    return a.finding_count === 1 ? `1 risky setting in this configuration file (${a.severity}).`
      : `${a.finding_count} risky settings in this configuration file. The worst one is ${a.severity}.`;
  }
  return a.finding_count === 1 ? `1 known security problem (${a.severity}).`
    : `${a.finding_count} known security problems. The worst one is ${a.severity}.`;
}

// opened: keys of the expanded fixes, kept by the caller so that a refresh does not close them.
// held: keys of the rows that were just marked. They stay in place until their Undo is over, otherwise the
// next row would move under the mouse and the second click of a double click would mark it too.
export function fixList(scan, actions, opened, held, preloaded = null) {
  const all = actions.items.flatMap((a) => a.finding_ids);
  let open = preloaded ? Promise.resolve(new Map(preloaded.map((f) => [f.id, f]))) : null;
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

  function startSteps(a, notes) {
    const check = ["Press ", h("strong", { text: "Scan again" }), " to check that it worked."];
    if (a.category === "dependency") {
      const noFix = a.unfixed_count === a.finding_count;
      if (noFix) return notes.map((n) => h("p", { class: "sub small", text: n }));
      const folder = (a.file_path ?? "").split("/").slice(0, -1).join("/");
      const extra = notes.filter((n) => !n.startsWith("Do this in the folder ") && n !== "Update it with your package manager.");
      return h("ol", { class: "start-steps" },
        a.command
          ? h("li", {}, `Open a terminal in the project folder${folder ? ` (${folder})` : ""} and run:`,
            copyBox(a.command), extra.map((n) => h("p", { class: "sub small", text: n })))
          : h("li", {}, "Update it with your package manager.", extra.map((n) => h("p", { class: "sub small", text: n }))),
        h("li", {}, ...check));
    }
    if (a.category === "secret") {
      const one = a.finding_count === 1;
      return h("ol", { class: "start-steps" },
        h("li", {}, `${one ? "If it is real: remove it from the file and change it at the provider."
          : "If they are real: remove them from the file and change them at the provider."} `, ...check),
        h("li", {}, h("div", { class: "row" },
          h("span", { text: one ? "If it is only an example:" : "If they are only examples:" }), falseAlarms(a))));
    }
    const one = a.finding_count === 1;
    return h("ol", { class: "start-steps" },
      h("li", {}, "Open ", h("strong", { text: "Show findings" }), " below to see what to change and why. ", ...check),
      h("li", {}, h("div", { class: "row" },
        h("span", { text: one ? "If this setting is intentional:" : "If these settings are intentional:" }), falseAlarms(a))));
  }

  function startCard(a) {
    const { title, notes } = describeFix(a);
    return h("section", { class: "fix card start-here", "aria-label": "Start here" },
      h("div", { class: "start-head" },
        h("div", { class: "row" }, h("span", { class: "start-eyebrow", text: "Start here" }), severityBadge(a.severity)),
        h("span", { class: "small muted fix-count", text: count(a.finding_count, "problem") })),
      h("h3", { text: title }),
      h("p", { class: "start-why", text: whyOf(a) }),
      startSteps(a, notes),
      findingsOf(a));
  }

  function afterCard(a) {
    const { title, notes } = describeFix(a);
    return h("li", { class: "fix card" }, h("div", {}, severityBadge(a.severity)),
      h("div", { class: "fix-body" }, h("h3", { text: title }), a.command ? copyBox(a.command) : null,
        notes.map((n) => h("p", { class: "sub small", text: n })),
        a.category === "dependency" ? null : falseAlarms(a), findingsOf(a)),
      h("div", { class: "small muted fix-count", text: count(a.finding_count, "problem") }));
  }

  if (!actions.items.length) {
    return h("div", { class: "card" }, h("p", { class: "state", text: scan.status === "failed" ? "The scan failed, so there is no fix list."
      : scan.summary.risk.incomplete ? "Nothing to fix in the parts that were checked. The rest is unknown." : "Nothing to fix in what was checked." }));
  }
  const [first, ...rest] = actions.items;
  return h("div", {},
    startCard(first),
    rest.length ? [h("h2", { class: "after-heading", text: "After that" }), h("ol", { class: "fixes" }, rest.map(afterCard))] : null);
}
