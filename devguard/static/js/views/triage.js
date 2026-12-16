// Marking findings as open, known or false alarm: one click saves, and for six seconds it can be undone.
import { api } from "../api.js";
import { h, mount, statusLabel } from "../dom.js";

export const STATUSES = ["open", "acknowledged", "false_positive"];
const UNDO_MS = 6000;
const MAX_IDS = 500;             // the API's upper bound for one request
let timer = null;
let inRow = null;                // {text, button} of an Undo that is shown inside a row of the fix list
let latest = 0;                  // only the newest change may show its Undo
let queue = Promise.resolve();   // saves run one after another, so an Undo never overtakes a newer mark
const inOrder = (job) => (queue = queue.then(job, job));

// Views that show statuses redraw themselves after every change, as long as they are on the page.
export function onTriage(alive, redraw) {
  const run = (ev) => { if (alive()) redraw(ev.detail); else document.removeEventListener("triage", run); };
  document.addEventListener("triage", run);
}
const announce = (ids, undone, row) => document.dispatchEvent(new CustomEvent("triage", { detail: { ids, undone, inRow: Boolean(row?.isConnected) } }));

const showToast = (...content) => mount(document.getElementById("toast"), content.length ? h("div", { class: "toast" }, content) : null);

function closeUndo() {
  clearTimeout(timer);
  inRow?.button.remove();
  inRow = null;
  showToast();
}

// Six seconds after the last change its Undo disappears, and the fix list may drop the marked rows.
function settleLater() {
  clearTimeout(timer);
  timer = setTimeout(() => { closeUndo(); document.dispatchEvent(new CustomEvent("triage-settled")); }, UNDO_MS);
}

// The row is about to disappear or cannot be reached: the Undo moves to the message at the bottom for the rest of its time.
export function moveUndoToMessage() {
  if (!inRow) return;
  const { text, button } = inRow;
  inRow = null;
  showToast(h("span", { text }), button);
}
window.addEventListener("hashchange", moveUndoToMessage);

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

// problem: why the last attempt to undo failed.
function offerUndo(change, problem = "") {
  const { scanId, previous, text, mine, row } = change;
  const button = h("button", { class: "btn small", type: "button", text: "Undo", onclick: async () => {
    clearTimeout(timer);
    button.disabled = true;
    let error = null;
    try { await inOrder(() => restore(scanId, previous)); } catch (err) { error = err; }
    announce(previous.map((p) => p.finding_id), true, row);
    if (!error) row?.reset();
    if (mine !== latest) return;
    if (error) { offerUndo(change, `Could not undo. ${error.message}`); return; }
    closeUndo();
    showToast(h("span", { text: "Change undone." }));
    settleLater();
  } });
  closeUndo();
  if (row?.isConnected && !document.querySelector(".drawer")) {   // the drawer covers the rows
    inRow = { text: problem || text, button };
    row.offer(button, problem);
  } else showToast(h("span", { text: problem || text }), button);
  settleLater();
}

// Saves at once. A note that is not given stays as it is. Throws when nothing could be saved.
// row: shows the Undo itself instead of the message at the bottom, see fixlist.js.
export async function mark(scanId, ids, status, { note, row } = {}) {
  const mine = ++latest;
  closeUndo();                   // a new change closes the previous Undo
  let previous;
  try { previous = await inOrder(() => put(scanId, ids, note === undefined ? { status } : { status, note })); } catch (err) {
    if (mine === latest) settleLater();
    throw err;
  }
  announce(ids, false, row);
  row?.done();
  if (mine !== latest) return;
  const same = previous.every((p) => p.status === status);
  const text = same ? "Note saved." : `${ids.length > 1 ? `${ids.length} findings marked` : "Marked"} as “${statusLabel(status)}”.`;
  offerUndo({ scanId, previous, text, mine, row });
}
