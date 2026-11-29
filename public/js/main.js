// Entry point: router, top bar, exports, theme.
import { h, svgEl, plural, download, announce } from "./dom.js";
import { store, subscribe, runAnalysis } from "./api.js";
import * as overview from "./views/overview.js";
import * as incidents from "./views/incidents.js";
import * as alerts from "./views/alerts.js";
import * as rules from "./views/rules.js";
import * as analyze from "./views/analyze.js";

const VIEWS = { overview, incidents, alerts, rules, analyze };
const NAV = [["overview", "Overview"], ["incidents", "Incidents"], ["alerts", "Alerts"], ["rules", "Rules"], ["analyze", "Analyze data"]];
const main = document.getElementById("main");
let cleanup = null;
let firstRender = true;
let renderedResult = null;   // the result the current page was drawn from

function parseHash() {
  const [name, id] = location.hash.replace(/^#\/?/, "").split("/");
  return { name: VIEWS[name] ? name : "overview", id: id ? decodeURIComponent(id) : null };
}
function navigate(hash) {
  if (location.hash === hash) renderRoute(true); else location.hash = hash;
}

function emptyState() {
  const loading = store.loading;
  return [
    h("h1", {}, loading ? "Analysing logs" : "No data loaded"),
    loading ? h("p", { class: "loading" }, "This usually takes a moment.")
      : h("p", { class: "empty" }, store.error ? store.error.message : "Load sample data or upload your own logs to begin."),
    loading ? null : h("a", { class: "btn", href: "#/analyze" }, "Choose data"),
  ];
}

function renderRoute(focus) {
  if (cleanup) { cleanup(); cleanup = null; }
  const route = parseHash();
  const view = VIEWS[route.name];
  main.replaceChildren();
  renderedResult = store.result;
  main.setAttribute("aria-busy", store.loading ? "true" : "false");
  if (view.needsData && !store.result) main.append(...emptyState());
  else cleanup = view.render(main, { route, store, navigate }) || null;
  document.title = `${view.title} - SentinelLite`;
  drawChrome(route);
  if (!firstRender || focus) { window.scrollTo(0, 0); }
  if (focus && !firstRender) main.focus({ preventScroll: true });
  if (!firstRender) announce(`${view.title} page`);
  firstRender = false;
}

// ---- top bar ----
function themeButton() {
  const dark = document.documentElement.dataset.theme === "dark";
  return h("button", { class: "btn quiet small", type: "button", "aria-pressed": dark ? "true" : "false", onclick: () => {
    const next = dark ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem("sentinel-theme", next); } catch (err) { /* private mode: the choice just will not persist */ }
    drawChrome(parseHash());
  } }, "Dark theme");
}

function drawChrome(route) {
  const r = store.result;
  const counts = { incidents: r ? r.incidents.length : null, alerts: r ? r.alerts.length : null };
  document.getElementById("nav").replaceChildren(...NAV.map(([name, label]) => h("li", {},
    h("a", { href: `#/${name}`, "aria-current": route.name === name ? "page" : null },
      label, counts[name] != null ? h("span", { class: "count" }, counts[name]) : null))));
  const tools = [];
  if (store.loading) tools.push(h("span", { class: "where", role: "status" }, "Analysing"));
  else if (r) tools.push(h("span", { class: "where" }, r.dataset.label));
  if (r) {
    tools.push(
      h("button", { class: "btn quiet small", type: "button", onclick: () => download("sentinel-report.md", "text/markdown", r.report_md) }, "Report"),
      h("button", { class: "btn quiet small", type: "button", onclick: () => {
        const { report_md, rules: _rules, config_spec, ...data } = r;
        download("sentinel-result.json", "application/json", JSON.stringify(data, null, 2));
      } }, "JSON"));
  }
  tools.push(themeButton());
  document.getElementById("tools").replaceChildren(...tools);
}

document.getElementById("brand-mark").append(svgEl("svg", { viewBox: "0 0 32 32", "aria-hidden": "true" },
  svgEl("rect", { width: 32, height: 32, rx: 6, fill: "var(--brand)" }),
  svgEl("path", { d: "M4 18h6l2-9 3 15 3-11 2 5h8", fill: "none", stroke: "var(--on-brand)", "stroke-width": 2.4, "stroke-linecap": "round", "stroke-linejoin": "round" })));

window.addEventListener("hashchange", () => renderRoute(true));
subscribe(() => {
  if (store.loading) { drawChrome(parseHash()); main.setAttribute("aria-busy", "true"); return; }
  // A failed run leaves the old result in place; the page that started it shows the error itself.
  if (store.result !== renderedResult || !store.result) renderRoute(false);
  else drawChrome(parseHash());
  if (store.result && !store.error) announce(`${store.result.dataset.label}: ${plural(store.result.alerts.length, "alert")}, ${plural(store.result.incidents.length, "incident")}.`);
});

renderRoute(false);
runAnalysis({ kind: "default" }).then((error) => { if (error && !store.result) location.hash = "#/analyze"; });
