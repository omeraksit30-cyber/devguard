import { api } from "../api.js";
import { h, mount } from "../dom.js";
import { navigate } from "../router.js";

export async function newScan(root, ctx) {
  const projects = (await api.get("/projects")).items.filter((p) => p.can_scan);
  const option = (p) => h("option", { value: p.path, text: `${p.name} — ${p.display_path}` });
  const samples = projects.filter((p) => p.source === "sample");
  const own = projects.filter((p) => p.source !== "sample");
  const picker = h("select", { id: "picker" },
    h("option", { value: "", text: projects.length ? "Choose a project…" : "No projects yet" }), own.map(option),
    samples.length ? h("optgroup", { label: "Sample projects" }, samples.map(option)) : null);
  const path = h("input", { type: "text", id: "target", autocomplete: "off", spellcheck: "false", placeholder: "/path/to/your/project",
    "aria-describedby": "target-hint", value: ctx.query.get("path") ?? "" });
  const label = h("input", { type: "text", id: "label", maxlength: 200, placeholder: "e.g. before upgrade" });
  const confirm = h("input", { type: "checkbox", id: "confirm" });
  const consent = h("div", { class: "field" }, h("label", { class: "check", for: "confirm" }, confirm, "I am allowed to scan this folder."));
  const error = h("div", { role: "alert" });
  const submit = h("button", { class: "btn primary", type: "submit", text: "Scan" });

  // Either a project from the list or a new path. Permission is asked only for a new path.
  const sync = () => {
    const known = picker.value !== "";
    path.required = confirm.required = !known;
    consent.hidden = known;
  };
  picker.addEventListener("change", () => { if (picker.value) path.value = ""; sync(); });
  path.addEventListener("input", () => { if (path.value.trim()) picker.value = ""; sync(); });

  const form = h("form", { class: "card", onsubmit: async (ev) => {
    ev.preventDefault();
    if (!picker.value && !confirm.checked) return;
    submit.disabled = true; submit.textContent = "Starting…"; mount(error);
    try {
      // Adding a folder that is already in the list is harmless: the server returns the known project.
      const target = picker.value || (await api.post("/projects", { path: path.value, authorized: true })).path;
      const scan = await api.post("/scans", { target_path: target, label: label.value.trim() || null });
      navigate(`/scans/${scan.id}`);
    } catch (err) {
      mount(error, h("div", { class: "banner error", text: err.message }));
      submit.disabled = false; submit.textContent = "Scan";
    }
  } },
    error,
    h("div", { class: "field" }, h("label", { for: "picker", text: "Project" }), picker),
    h("div", { class: "field" }, h("label", { for: "target", text: "Or paste the path of a new project folder" }), path,
      h("p", { class: "hint", id: "target-hint", text: "On macOS, select the folder in Finder and press Option + Command + C to copy its path." })),
    consent,
    h("div", { class: "field" }, h("label", { for: "label" }, "Label ", h("span", { class: "hint", text: "(optional)" })), label),
    h("div", { class: "row" }, submit, h("a", { class: "btn", href: "#/", text: "Cancel" })));

  sync();
  mount(root,
    h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "New scan" }),
      h("p", { class: "sub", text: "Checks packages, passwords and keys, and configuration files. Everything runs on this computer." }))),
    form);
  if (ctx.query.has("add") || ctx.query.has("path")) path.focus();
}
