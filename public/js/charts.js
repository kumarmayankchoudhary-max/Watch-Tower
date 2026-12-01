// The overview chart: event volume per log source on top, one row per suspicious address below,
// both on the same time axis. A time slot that raised an alert is drawn in that alert's severity
// colour, so attacks stand out from the normal background traffic.
import { h, svgEl, clock, shortDay, toMs, num, plural, sourceName, timeOf, glyph, SEVERITIES, cap } from "./dom.js";

const SOURCE_ORDER = ["auth", "web", "firewall", "cloud"];
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const TRACE_H = 34, TRACE_GAP = 8, LADDER_H = 34, MAX_LADDER_ROWS = 8;
const TICK_MINUTES = [5, 10, 15, 30, 60, 120, 180, 360, 720, 1440, 2880, 10080];
const MARK_PATHS = {
  critical: "M6 .4 11.6 6 6 11.6.4 6Z", high: "M6 .8 11.8 11.2H.2Z",
  medium: "M1 1H11V11H1Z", low: "M6 .8A5.2 5.2 0 1 1 5.99.8Z",
};

function bucketLabel(seconds) {
  if (seconds < 3600) return `${seconds / 60} minutes`;
  return seconds === 3600 ? "hour" : `${seconds / 3600} hours`;
}

/** Draw the chart into `box`. Returns a cleanup function that stops watching for resizes. */
export function renderTimeline(box, readout, result) {
  const act = result.summary.activity;
  if (!act) {
    box.replaceChildren(h("p", { class: "empty" }, "No events were read, so there is nothing to chart."));
    return () => {};
  }
  const sources = SOURCE_ORDER.filter((s) => act.counts[s]);
  const n = act.counts[sources[0]].length;
  const t0 = toMs(act.start), slot = act.bucket_seconds * 1000, t1 = t0 + n * slot;
  const incidents = result.incidents.slice(0, MAX_LADDER_ROWS);
  const hidden = result.incidents.length - incidents.length;

  // For every source and time slot: the worst severity of an alert that was active in it.
  const hot = {};
  for (const a of result.alerts) {
    if (!act.counts[a.source]) continue;
    const row = hot[a.source] || (hot[a.source] = new Array(n).fill(null));
    const first = Math.max(0, Math.floor((toMs(a.first_seen) - t0) / slot));
    const last = Math.min(n - 1, Math.floor((toMs(a.last_seen) - t0) / slot));
    for (let i = first; i <= last; i++) {
      if (!row[i] || SEV_RANK[a.severity] > SEV_RANK[row[i]]) row[i] = a.severity;
    }
  }

  let lastWidth = 0;
  function draw() {
    const width = Math.max(Math.floor(box.clientWidth), 300);
    if (width === lastWidth) return;
    lastWidth = width;
    const compact = width < 640;
    const labelW = compact ? 96 : 184, padR = 14;
    const plotL = labelW, plotW = width - labelW - padR;
    const x = (t) => plotL + ((t - t0) / (t1 - t0)) * plotW;

    const grid = svgEl("g"), traces = svgEl("g", { "aria-hidden": "true" }), ladder = svgEl("g"), axis = svgEl("g", { "aria-hidden": "true" });
    let y = 4;

    traces.append(svgEl("text", { class: "caption", x: 0, y: y + 11 }, `Events per ${bucketLabel(act.bucket_seconds)}`));
    y += 24;
    const traceTop = y;
    for (const src of sources) {
      const counts = act.counts[src], peak = Math.max(...counts, 1), total = counts.reduce((a, b) => a + b, 0);
      traces.append(
        svgEl("text", { class: "lbl", x: 0, y: y + 14 }, sourceName(src)),
        svgEl("text", { x: 0, y: y + 30 }, `${num(total)} events`),
        svgEl("line", { class: "rowline", x1: plotL, x2: plotL + plotW, y1: y + TRACE_H + 0.5, y2: y + TRACE_H + 0.5 }),
      );
      const bw = plotW / n;
      counts.forEach((c, i) => {
        if (!c) return;
        const bh = Math.max(2, (c / peak) * (TRACE_H - 2));
        const sev = hot[src] && hot[src][i];
        traces.append(svgEl("rect", {
          class: `bar${sev ? " sev-" + sev : ""}`, x: (plotL + i * bw).toFixed(2), y: (y + TRACE_H - bh).toFixed(2),
          width: Math.max(1, bw - 1).toFixed(2), height: bh.toFixed(2),
        }));
      });
      y += TRACE_H + TRACE_GAP;
    }
    y += 10;

    ladder.append(svgEl("text", { class: "caption", x: 0, y: y + 11 }, "Suspicious addresses, highest risk first"));
    y += 22;
    const ladderTop = y;
    for (const inc of incidents) {
      const mid = y + LADDER_H / 2;
      const link = svgEl("a", {
        href: `#/incidents/${inc.id}`,
        "aria-label": `${inc.ip}, risk ${inc.risk}, ${inc.severity}, ${plural(inc.stages.length, "alert")}. Open incident`,
      });
      link.append(
        svgEl("rect", { class: "hit", x: -4, y, width: width + 4, height: LADDER_H, rx: 4 }),
        svgEl("text", { class: "lbl", x: 0, y: y + 15 }, inc.ip),
        svgEl("text", { x: 0, y: y + 30 }, compact ? `risk ${inc.risk}` : `risk ${inc.risk}, ${plural(inc.stages.length, "alert")}`),
      );
      const times = inc.stages.flatMap((s) => [toMs(s.time), toMs(s.end)]);
      link.append(svgEl("line", { class: "rowline", x1: x(Math.min(...times)), x2: x(Math.max(...times)), y1: mid, y2: mid }));
      for (const st of inc.stages) {
        const xs = x(toMs(st.time)), xe = x(toMs(st.end));
        if (xe - xs > 1) link.append(svgEl("rect", { class: `span sev-${st.severity}`, x: xs, y: mid - 3, width: xe - xs, height: 6, rx: 2 }));
      }
      for (const st of inc.stages) {
        link.append(svgEl("g", { transform: `translate(${(x(toMs(st.time)) - 6).toFixed(1)} ${(mid - 6).toFixed(1)})` },
          svgEl("path", { class: `mark sev-${st.severity}`, d: MARK_PATHS[st.severity] || MARK_PATHS.low }),
          svgEl("title", {}, `${st.title}, ${st.severity}, ${timeOf(st.time)}`)));
      }
      ladder.append(link);
      y += LADDER_H;
    }
    if (hidden > 0) {
      ladder.append(svgEl("a", { href: "#/incidents" },
        svgEl("text", { x: plotL, y: y + 18, fill: "currentColor" }, `${hidden} more on the Incidents page`)));
      y += 28;
    }
    if (!incidents.length) {
      ladder.append(svgEl("text", { x: plotL, y: y + 20 }, "No suspicious addresses."));
      y += 30;
    }
    const bottom = y;

    // time axis: about 8 ticks, aligned to round clock times
    const span = t1 - t0;
    const maxTicks = Math.max(2, Math.min(8, Math.floor(plotW / 64)));
    const stepMin = TICK_MINUTES.find((m) => span / (m * 60000) <= maxTicks) || TICK_MINUTES[TICK_MINUTES.length - 1];
    const step = stepMin * 60000, multiDay = span > 36 * 3600000;
    for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) {
      const tx = x(t);
      grid.append(svgEl("line", { class: "grid", x1: tx, x2: tx, y1: traceTop - 4, y2: bottom }));
      axis.append(svgEl("text", { x: tx, y: bottom + 18, "text-anchor": "middle" },
        multiDay ? `${shortDay(t)} ${clock(t)}` : clock(t)));
    }
    const cross = svgEl("line", { class: "cross", y1: traceTop - 4, y2: bottom, x1: 0, x2: 0, visibility: "hidden" });

    const svg = svgEl("svg", {
      class: "chart", width, height: bottom + 28, viewBox: `0 0 ${width} ${bottom + 28}`, role: "group",
      "aria-label": "Timeline: event volume per log source and the alerts raised by each suspicious address. The Incidents page has the same information as text.",
    }, grid, traces, ladder, axis, cross);

    svg.addEventListener("pointermove", (ev) => {
      const box_ = svg.getBoundingClientRect();
      const px = ((ev.clientX - box_.left) / box_.width) * width;
      if (px < plotL || px > plotL + plotW) return hideReadout();
      const i = Math.min(n - 1, Math.max(0, Math.floor(((px - plotL) / plotW) * n)));
      const cx = plotL + ((i + 0.5) / n) * plotW;
      cross.setAttribute("x1", cx); cross.setAttribute("x2", cx); cross.setAttribute("visibility", "visible");
      showReadout(i);
    });
    svg.addEventListener("pointerleave", hideReadout);
    box.replaceChildren(svg);

    function hideReadout() {
      cross.setAttribute("visibility", "hidden");
      readout.replaceChildren("Move over the chart to read a time slot.");
    }
  }

  function showReadout(i) {
    const start = t0 + i * slot, end = start + slot;
    const parts = sources.map((s) => `${sourceName(s)} ${num(act.counts[s][i])}`);
    const starting = result.alerts.filter((a) => { const t = toMs(a.first_seen); return t >= start && t < end; });
    const bits = [h("b", {}, `${clock(start)} to ${clock(end)}`), "  ", parts.join(", ")];
    if (starting.length) bits.push(". Alerts starting: ", starting.map((a) => `${a.rule} (${a.ip || "no address"})`).join(", "));
    readout.replaceChildren(...bits);
  }

  draw();
  readout.replaceChildren("Move over the chart to read a time slot.");
  let lastWidth = box.clientWidth;
  let rafId = 0;
  const observer = new ResizeObserver(() => {
    const w = box.clientWidth;
    if (!w || w === lastWidth) return;
    lastWidth = w;
    cancelAnimationFrame(rafId);
    rafId = requestAnimationFrame(draw);
  });
  observer.observe(box);
  return () => {
    cancelAnimationFrame(rafId);
    observer.disconnect();
  };
}

/** The key under the chart: severity shapes and what the bar colours mean. */
export function chartLegend() {
  return h("div", { class: "legend" },
    h("span", { class: "sw" }, h("i", {}), "Normal activity"),
    h("span", { class: "sw" }, h("i", { class: "alert" }), "Time slot that raised an alert, coloured by its worst severity"),
    SEVERITIES.map((s) => h("span", { class: `sev sev-${s}` }, glyph(s), cap(s))));
}
