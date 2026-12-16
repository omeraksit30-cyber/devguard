// Classic script, loaded in <head> before the stylesheet so the first paint already has the right colours.
(() => {
  const KEY = "devguard-theme";
  const dark = window.matchMedia("(prefers-color-scheme: dark)");
  const read = () => {
    try { const v = localStorage.getItem(KEY); return v === "light" || v === "dark" ? v : "system"; } catch { return "system"; }
  };
  let choice = read();
  const apply = () => { document.documentElement.dataset.theme = choice === "system" ? (dark.matches ? "dark" : "light") : choice; };
  apply();
  dark.addEventListener("change", apply);
  document.addEventListener("DOMContentLoaded", () => {
    const select = document.getElementById("theme");
    select.value = choice;
    select.addEventListener("change", () => {
      choice = select.value;
      apply();
      try { localStorage.setItem(KEY, choice); } catch { /* the choice then lasts until the page is closed */ }
    });
  });
})();
