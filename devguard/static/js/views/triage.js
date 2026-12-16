// Marking findings as open, known or false alarm: one click saves, and for six seconds it can be undone.
import { api } from "../api.js";
import { h, mount, statusLabel } from "../dom.js";

export const STATUSES = ["open", "acknowledged", "false_positive"];
const UNDO_MS = 6000;
const MAX_IDS = 500;             // the API's upper bound for one request
let timer = null;
let latest = 0;                  // only the newest change may show its Undo
let queue = Promise.resolve();   // saves run one after another, so an Undo never overtakes a newer mark
const inOrder = (job) => (queue = queue.then(job, job));

// Views that show statuses redraw themselves after every change, as long as they are on the page.
export function onTriage(alive, redraw) {
  const run = (ev) => { if (alive()) redraw(ev.detail); else document.removeEventListener("triage", run); };
  document.addEventListener("triage", run);
}
const announce = (ids, undone) => document.dispatchEvent(new CustomEvent("triage", { detail: { ids, undone } }));

function toast(...content) {
  clearTimeout(timer);
  mount(document.getElementById("toast"), content.length ? h("div", { class: "toast" }, content) : null);
  if (content.length) timer = setTimeout(toast, UNDO_MS);
}

async function put(scanId, ids, change) {
  const previous = [];
  try {
    for (let i = 0; i < ids.length; i += MAX_IDS) {
      previous.push(...(await api.put(`/scans/${scanId}/triage`, { finding_ids: ids.slice(i, i + MAX_IDS), ...change })).previous);
    }
  } catch (err) {
    if (previous.length) await restore(scanId, previous).catch(() => {});   // all or nothing, also across requests
    throw err;
  }
  return previous;
}

async function restore(scanId, previous) {
  const groups = new Map();
  for (const { finding_id: id, status, note } of previous) {
    const key = JSON.stringify({ status, note });
    groups.set(key, [...(groups.get(key) ?? []), id]);
  }
  for (const [change, ids] of groups) await put(scanId, ids, JSON.parse(change));
}

function offerUndo(scanId, previous, text, mine) {
  const button = h("button", { class: "btn small", type: "button", text: "Undo", onclick: async () => {
    clearTimeout(timer);
    button.disabled = true;
    let error = null;
    try { await inOrder(() => restore(scanId, previous)); } catch (err) { error = err; }
    announce(previous.map((p) => p.finding_id), true);
    if (mine !== latest) return;
    if (error) offerUndo(scanId, previous, `Could not undo. ${error.message}`, mine); else toast(h("span", { text: "Change undone." }));
  } });
  toast(h("span", { text }), button);
}

// Saves at once. A note that is not given stays as it is. Throws when nothing could be saved.
export async function mark(scanId, ids, status, note) {
  const mine = ++latest;
  toast();                       // a new change closes the previous Undo
  const previous = await inOrder(() => put(scanId, ids, note === undefined ? { status } : { status, note }));
  announce(ids, false);
  if (mine !== latest) return;
  const same = previous.every((p) => p.status === status);
  offerUndo(scanId, previous, same ? "Note saved." : `${ids.length > 1 ? `${ids.length} findings marked` : "Marked"} as “${statusLabel(status)}”.`, mine);
}
