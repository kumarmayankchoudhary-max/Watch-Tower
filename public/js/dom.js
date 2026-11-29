// Small DOM and formatting helpers shared by every view.
// Everything is built with createElement/textContent - never innerHTML - because log lines are
// attacker-controlled text and must never be interpreted as markup.

const SVG_NS = "http://www.w3.org/2000/svg";

function append(node, children) {
  for (const child of children.flat(Infinity)) {
    if (child == null || child === false) continue;
    node.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value == null || value === false) continue;
    if (key === "class") node.className = value;
    else if (key.startsWith("on") && typeof value === "function") node.addEventListener(key.slice(2), value);
    else node.setAttribute(key, value === true ? "" : String(value));
  }
  append(node, children);
  return node;
}

export function svgEl(tag, attrs, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value != null) node.setAttribute(key, String(value));
  }
  append(node, children);
  return node;
}

// ---- severity: a shape as well as a colour, so it never relies on colour alone ----
const GLYPHS = {
  critical: ["path", { d: "M6 .4 11.6 6 6 11.6.4 6Z" }],
  high: ["path", { d: "M6 .8 11.8 11.2H.2Z" }],
  medium: ["rect", { x: 1, y: 1, width: 10, height: 10 }],
  low: ["circle", { cx: 6, cy: 6, r: 5.2 }],
};
export const SEVERITIES = ["critical", "high", "medium", "low"];
export const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

export function glyph(severity) {
  const [tag, attrs] = GLYPHS[severity] || GLYPHS.low;
  return svgEl("svg", { class: "glyph", viewBox: "0 0 12 12", "aria-hidden": "true", focusable: "false" }, svgEl(tag, attrs));
}
export const sevTag = (severity) => h("span", { class: `sev sev-${severity}` }, glyph(severity), cap(severity));

// ---- names ----
export const SOURCE_NAME = { auth: "SSH logins", web: "Web requests", firewall: "Firewall", cloud: "Cloud audit", correlation: "Correlation" };
export const sourceName = (s) => SOURCE_NAME[s] || s;
const SOURCE_SHORT = { auth: "SSH", web: "web", firewall: "firewall", cloud: "cloud audit", correlation: "correlation" };
/** "SSH and cloud audit logs" - for use inside a sentence. */
export function logsPhrase(sources) {
  const names = sources.map((s) => SOURCE_SHORT[s] || s);
  return `${names.length <= 1 ? names.join("") : names.slice(0, -1).join(", ") + " and " + names[names.length - 1]} ${names.length === 1 ? "log" : "logs"}`;
}

// ---- numbers and text ----
export const num = (n) => Number(n).toLocaleString("en");
export const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many || one + "s"}`;
export function joinWords(items) {
  if (items.length <= 1) return items.join("");
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

// ---- time. Log times are naive; read and print them as UTC so no browser time zone can shift them ----
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const pad = (n) => String(n).padStart(2, "0");
export const toMs = (iso) => Date.parse(iso + "Z");
export function clock(ms, seconds = false) {
  const d = new Date(ms);
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}${seconds ? ":" + pad(d.getUTCSeconds()) : ""}`;
}
export function dayLabel(ms) {
  const d = new Date(ms);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}`;
}
export function shortDay(ms) {
  const d = new Date(ms);
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`;
}
export const timeOf = (iso) => iso.slice(11, 19);
export function duration(seconds) {
  if (seconds < 1) return "under a second";
  if (seconds < 60) return `${seconds} seconds`;
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`;
  const hours = Math.floor(seconds / 3600), mins = Math.round((seconds % 3600) / 60);
  return mins ? `${hours} h ${mins} min` : `${hours} h`;
}

// ---- MITRE ATT&CK links. Only a well-formed technique id ever becomes a URL. ----
export function mitreLink(id) {
  const m = /^T(\d{4})(?:\.(\d{3}))?$/.exec(id || "");
  if (!m) return document.createTextNode(id || "");
  const url = `https://attack.mitre.org/techniques/T${m[1]}/${m[2] ? m[2] + "/" : ""}`;
  return h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, id);
}

// ---- tactic strip: how far along the ATT&CK sequence an attacker got ----
export function tacticStrip(order, reached, { big = false, severity = "low" } = {}) {
  const label = reached.length ? `Tactics reached: ${reached.join(", ")}` : "No tactic recorded";
  return h("div", { class: `tactics sev-${severity}${big ? " big" : ""}`, role: "img", "aria-label": label },
    order.map((t) => h("i", { class: reached.includes(t) ? "on" : "", title: t })));
}

// ---- page plumbing ----
export function announce(message) {
  const live = document.getElementById("status");
  if (live) live.textContent = message;
}

export function download(filename, mime, text) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const link = h("a", { href: url, download: filename });
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const isLocal = () => ["127.0.0.1", "localhost", "[::1]"].includes(location.hostname);
