import { h, num, plural, logsPhrase, dayLabel, clock, toMs, sourceName, cap, SEVERITIES, tacticStrip, glyph } from "../dom.js";
import { renderTimeline, chartLegend } from "../charts.js";

export const needsData = true;
export const title = "Overview";

function headline(r) {
  const { incidents, alerts, summary } = r;
  if (!summary.events_total) return "No events could be read.";
  if (!alerts.length) return `Nothing suspicious in ${num(summary.events_total)} events.`;
  if (!incidents.length) return `${plural(alerts.length, "alert")}, none with a source address.`;
  const parts = [`${plural(incidents.length, "suspicious address", "suspicious addresses")}.`];
  const gotIn = new Set(alerts.filter((a) => a.rule === "SSH-COMPROMISE").map((a) => a.ip)).size;
  const crossed = incidents.filter((i) => i.multi_stage).length;
  if (gotIn) parts.push(`${gotIn} likely got in.`);
  else if (crossed) parts.push(`${crossed} crossed systems.`);
  return parts.join(" ");
}

function subline(r) {
  const s = r.summary, top = r.incidents[0];
  const bits = [];
  if (s.window) {
    const a = toMs(s.window.start), b = toMs(s.window.end);
    bits.push(`Read ${num(s.events_total)} events from ${plural(Object.keys(s.files).length, "log file")}, ${dayLabel(a)}, ${clock(a)} to ${clock(b)}.`);
  } else {
    bits.push("None of the lines could be read. Check the file formats on the Analyze page.");
  }
  if (top) {
    bits.push(" Start with ", h("a", { href: `#/incidents/${top.id}` }, top.ip),
      ` (risk ${top.risk}). It raised ${plural(top.stages.length, "alert")} in the ${logsPhrase(top.sources)}.`);
  }
  return bits;
}

function topIncidents(r) {
  const list = r.incidents.slice(0, 4);
  if (!list.length) return h("p", { class: "empty" }, "No incident to show. Nothing in these logs matched a rule.");
  return [
    h("ul", { class: "top-inc" }, list.map((i) => h("li", {}, h("a", { href: `#/incidents/${i.id}`, class: `sev-${i.severity}`, "aria-label": `${i.ip}, risk ${i.risk}, ${i.severity}, ${plural(i.stages.length, "alert")}` },
      h("span", { class: "risk" }, i.risk),
      h("span", {}, h("span", { class: "ip" }, i.ip), h("br"),
        h("span", { class: "inc-meta" }, `${cap(i.severity)}, ${plural(i.stages.length, "alert")} in the ${logsPhrase(i.sources)}`),
        h("br"), tacticStrip(r.tactic_order, i.tactics, { severity: i.severity })))))),
    r.incidents.length > list.length
      ? h("p", { class: "muted" }, h("a", { href: "#/incidents" }, `All ${r.incidents.length} incidents`)) : null,
  ];
}

function analysed(r) {
  const s = r.summary, details = s.file_details || [];
  const peak = Math.max(1, ...details.map((d) => d.parsed));
  return [
    h("ul", { class: "files" }, details.map((d) => h("li", {},
      h("span", { class: "fname" }, d.name),
      h("span", { class: "num" }, d.source ? `${num(d.parsed)} events` : h("span", { class: "warn" }, "Not recognised")),
      h("span", { class: "muted" }, d.source ? `${sourceName(d.source)} log` : "No log type matched"),
      h("span", { class: d.skipped ? "warn num" : "muted num" }, `${num(d.skipped)} lines skipped`),
      d.source ? h("span", { class: "bar", "aria-hidden": "true" }, h("i", { "data-w": Math.round((d.parsed / peak) * 100) })) : null))),
    s.skipped_lines ? h("p", { class: "muted" }, "Skipped lines did not match the expected format. See the formats on the Analyze page.") : null,
  ];
}

export function render(root, { store }) {
  const r = store.result;
  const counts = SEVERITIES.map((sev) => h("div", { class: `sev-${sev}` }, h("b", {}, r.summary.by_severity[sev]),
    h("span", { class: "sev" }, glyph(sev), cap(sev))));

  const chartBox = h("div", { class: "chart-box" });
  const readout = h("p", { class: "readout", "aria-live": "off" });
  root.append(
    h("section", { class: "lead", "aria-labelledby": "ov-h" },
      h("div", {}, h("h1", { id: "ov-h" }, headline(r)), h("p", { class: "sub" }, subline(r))),
      h("div", { class: "sevcount", role: "group", "aria-label": "Alerts by severity" }, counts)),
    h("section", { class: "panel", "aria-labelledby": "tl-h" },
      h("h2", { id: "tl-h" }, "When it happened"),
      h("p", { class: "hint" }, "Event volume for each log source, then one row for each suspicious address. Select a row to open its incident."),
      chartBox, readout, chartLegend()),
    h("div", { class: "cols" },
      h("section", { class: "panel", "aria-labelledby": "ti-h" }, h("h2", { id: "ti-h" }, "Highest-risk incidents"), h("div", {}, topIncidents(r))),
      h("section", { class: "panel", "aria-labelledby": "an-h" }, h("h2", { id: "an-h" }, "What was analysed"), h("div", {}, analysed(r)))),
    h("p", { class: "foot" }, "Times are shown as written in the logs. Logs that carry a time zone are converted to UTC first."));

  // widths of the small bars are set through the CSSOM, which the content-security policy allows
  root.querySelectorAll("[data-w]").forEach((el) => { el.style.width = el.dataset.w + "%"; });
  return renderTimeline(chartBox, readout, r);
}
