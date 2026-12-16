// Filterable findings panel embedded in the scan detail page. Filter state lives in the URL hash.
import { api, qs } from "../api.js";
import { CATEGORIES, CATEGORY_LABEL, SEVERITIES, errorBox, h, loading, mount, statusBadge } from "../dom.js";
import { setQuery } from "../router.js";
import { findingsTable, openFindingDrawer } from "./components.js";

const PAGE = 100;
const MAX_LIMIT = 2000;  // the API's upper bound for one request

export function findingsPanel(scan, query, onTriageChanged) {
  const state = {
    category: CATEGORIES.includes(query.get("category")) ? query.get("category") : "",
    severity: (query.get("severity") || "").split(",").filter((x) => SEVERITIES.includes(x)),
    triage: ["open", "acknowledged", "false_positive"].includes(query.get("triage")) ? query.get("triage") : "",
    fp: query.get("fp") === "1",
    q: query.get("q") || "",
    group: query.get("group") === "1",
  };
  const body = h("div", {}, loading());
  const tabs = h("div", { class: "tabs", role: "tablist", "aria-label": "Category" });
  let seq = 0;
  let items = [];

  const load = (offset, limit) => api.get(`/scans/${scan.id}/findings` + qs({
    category: state.category, severity: state.severity, q: state.q,
    triage: state.triage || (state.fp ? "all" : ""), sort: state.group ? "category" : "severity", offset, limit,
  }));

  // keepRows: after a triage change, list as many rows as before instead of jumping back to the first page.
  async function refresh({ keepRows = false } = {}) {
    if (seq > 0 && !body.isConnected) return;
    setQuery({ view: "all", category: state.category, severity: state.severity.join(","), triage: state.triage, fp: state.fp, q: state.q, group: state.group });
    renderTabs();
    clear.hidden = !(state.category || state.severity.length || state.triage || state.fp || state.q);
    const mine = ++seq;
    try {
      const data = await load(0, keepRows ? Math.min(Math.max(PAGE, items.length), MAX_LIMIT) : PAGE);
      if (mine !== seq) return;
      items = data.items;
      renderTable(data.total);
    } catch (err) { if (mine === seq) mount(body, errorBox(err, () => refresh())); }
  }

  function renderTable(total) {
    const cat = state.category && scan.summary.by_category[state.category];
    const unknown = cat && cat.status !== "success";
    const error = h("div", { role: "alert" });
    const more = items.length < total ? h("button", { class: "btn", type: "button", text: "Show more", onclick: async () => {
      const mine = seq;
      more.disabled = true;
      try {
        const data = await load(items.length, PAGE);
        if (mine !== seq) return;
        items = items.concat(data.items);
        renderTable(data.total)?.focus();
      } catch (err) { if (mine === seq) { mount(error, errorBox(err)); more.disabled = false; } }
    } }) : null;
    mount(body,
      h("p", { class: "small muted", role: "status", text: total ? `Showing ${items.length} of ${total}` : "Showing 0 findings" }),
      findingsTable(items, {
        group: state.group, partial: items.length < total,
        onOpen: (f) => openFindingDrawer(f.id, () => { onTriageChanged?.(); refresh({ keepRows: true }); }),
        emptyText: unknown ? "This scanner did not complete, so results for this category are unknown — not clean."
          : "No findings match the current filters.",
      }),
      error, more && h("p", { class: "more" }, more));
    return more;
  }

  function renderTabs() {
    const tab = (value, label, extra) => h("button", { class: "tab", type: "button", role: "tab", "aria-selected": String(state.category === value),
      onclick: () => { state.category = value; refresh(); } }, label, extra);
    mount(tabs, tab("", "All", h("span", { class: "count", text: String(scan.summary.total) })),
      CATEGORIES.map((c) => {
        const e = scan.summary.by_category[c];
        return tab(c, CATEGORY_LABEL[c], e.status === "success" ? h("span", { class: "count", text: String(e.count) }) : statusBadge(e.status));
      }));
  }

  let timer;
  const clear = h("button", { class: "btn small", type: "button", text: "Clear filters", onclick: () => {
    clearTimeout(timer);
    Object.assign(state, { category: "", severity: [], triage: "", fp: false, q: "" });
    search.value = ""; triage.value = "";
    filters.querySelectorAll("input[type=checkbox]").forEach((box) => { box.checked = box === groupBox ? state.group : false; });
    refresh();
    search.focus();
  } });
  const search = h("input", { type: "search", placeholder: "Search title, ID or target", "aria-label": "Search findings", value: state.q,
    oninput: (ev) => { clearTimeout(timer); timer = setTimeout(() => { state.q = ev.target.value.trim(); refresh(); }, 250); } });
  const sevBoxes = h("fieldset", {}, h("legend", { text: "Severity" }), SEVERITIES.map((sv) =>
    h("label", {}, h("input", { type: "checkbox", checked: state.severity.includes(sv), onchange: (ev) => {
      state.severity = ev.target.checked ? [...state.severity, sv] : state.severity.filter((x) => x !== sv); refresh();
    } }), sv.charAt(0).toUpperCase() + sv.slice(1))));
  const triage = h("select", { "aria-label": "Status", onchange: (ev) => { state.triage = ev.target.value; refresh(); } },
    [["", "Any status"], ["open", "Open"], ["acknowledged", "Acknowledged"], ["false_positive", "False positive"]]
      .map(([v, t]) => h("option", { value: v, selected: state.triage === v, text: t })));
  const box = (key) => h("input", { type: "checkbox", checked: state[key], onchange: (ev) => { state[key] = ev.target.checked; refresh(); } });
  const groupBox = box("group");
  const filters = h("div", { class: "filters" }, search, sevBoxes, triage, h("label", {}, box("fp"), "Show false positives"),
    h("label", {}, groupBox, "Group by category"), clear);

  refresh();
  return h("section", { "aria-label": "Findings" },
    tabs, filters, body);
}
