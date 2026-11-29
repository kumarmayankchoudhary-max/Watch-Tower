import { h, plural, joinWords, logsPhrase, sourceName, sevTag, glyph, cap, tacticStrip, mitreLink, timeOf, clock, toMs, dayLabel, duration, announce } from "../dom.js";

export const needsData = true;
export const title = "Incidents";

function listItem(inc, selected, order) {
  return h("li", {}, h("a", { href: `#/incidents/${inc.id}`, class: `sev-${inc.severity}`, "aria-current": selected ? "true" : null,
    "aria-label": `${inc.ip}, risk ${inc.risk}, ${inc.severity}, ${plural(inc.stages.length, "alert")}, ${duration(inc.duration_s)}` },
    h("span", { class: "risk" }, inc.risk),
    h("span", {}, h("span", { class: "ip" }, inc.ip), h("br"),
      h("span", { class: "inc-meta" }, `${cap(inc.severity)}, ${logsPhrase(inc.sources)}, ${duration(inc.duration_s)}`)),
    tacticStrip(order, inc.tactics, { severity: inc.severity })));
}

function step(stage, alert) {
  const repeat = stage.count > 1 ? `${plural(stage.count, "event")}${stage.end !== stage.time ? ` over ${duration(Math.round((toMs(stage.end) - toMs(stage.time)) / 1000))}` : ""}` : "1 event";
  return h("li", { class: `step sev-${stage.severity}` },
    h("span", { class: "when" }, timeOf(stage.time)),
    h("span", { class: "node" }, glyph(stage.severity)),
    h("div", {},
      h("h4", {}, stage.title),
      h("p", { class: "tags" },
        h("span", {}, `${cap(stage.severity)}`), h("span", {}, sourceName(stage.source)), h("span", {}, stage.rule),
        h("span", {}, mitreLink(stage.mitre), stage.tactic && stage.tactic !== "Multiple" ? `, ${stage.tactic}` : ""),
        h("span", {}, repeat), h("a", { href: `#/alerts/${stage.alert_id}` }, `Alert ${stage.alert_id}`)),
      alert ? h("p", {}, alert.description) : null,
      alert && alert.evidence.length ? h("details", { class: "ev" }, h("summary", {}, "Show log lines"),
        h("pre", { class: "evidence", tabindex: "0" }, alert.evidence.join("\n"))) : null));
}

function detail(inc, r) {
  const byId = new Map(r.alerts.map((a) => [a.id, a]));
  const a0 = toMs(inc.first_seen), a1 = toMs(inc.last_seen);
  const copyNote = h("span", { class: "muted", role: "status" });
  const copy = h("button", { class: "btn quiet small", type: "button", onclick: async () => {
    try { await navigator.clipboard.writeText(inc.ip); copyNote.textContent = "Copied"; announce(`Copied ${inc.ip}`); }
    catch (err) { copyNote.textContent = "Copy was blocked. Select the address and copy it by hand."; }
  } }, "Copy address");

  return h("article", { class: `detail sev-${inc.severity}`, "aria-labelledby": "inc-h" },
    h("div", { class: "detail-head" },
      h("div", {},
        h("h2", { id: "inc-h", class: "h-title" }, inc.ip),
        h("p", { class: "facts" },
          h("span", {}, sevTag(inc.severity)),
          h("span", {}, h("b", {}, inc.id)),
          h("span", {}, `${dayLabel(a0)}, ${clock(a0, true)} to ${clock(a1, true)}`),
          h("span", {}, `${duration(inc.duration_s)} long`),
          h("span", {}, `${plural(inc.stages.length, "alert")} in the ${logsPhrase(inc.sources)}`)),
        h("p", { class: "facts" }, copy, copyNote)),
      h("div", { class: "big-risk" }, h("span", { class: "risk" }, inc.risk), h("small", {}, "risk, out of 100"),
        h("details", { class: "how" }, h("summary", {}, "How risk is scored"),
          h("p", {}, "Worst severity sets the base: critical 60, high 40, medium 20, low 10. Each extra rule adds 8 (up to 24). Each extra log source adds 10 (up to 16). It is a triage order, not a probability.")))),
    h("section", { "aria-labelledby": "reach-h" },
      h("h3", { id: "reach-h", class: "h-sec" }, "How far it got"),
      h("p", { class: "muted" }, inc.tactics.length ? `Reached ${joinWords(inc.tactics)}. Each block is one MITRE ATT&CK tactic, left to right in the order attackers usually move through them.` : "No ATT&CK tactic was recorded for this incident."),
      tacticStrip(r.tactic_order, inc.tactics, { big: true, severity: inc.severity }),
      h("div", { class: "tactics-key", "aria-hidden": "true" }, h("span", {}, r.tactic_order[0]), h("span", {}, r.tactic_order[r.tactic_order.length - 1]))),
    h("section", { "aria-labelledby": "path-h" },
      h("h3", { id: "path-h", class: "h-sec" }, "What it did, in order"),
      h("ol", { class: "path" }, inc.stages.map((s) => step(s, byId.get(s.alert_id))))),
    h("section", { "aria-labelledby": "todo-h" },
      h("h3", { id: "todo-h", class: "h-sec" }, "What to do"),
      h("ol", { class: "todo" }, inc.actions.map((a) => h("li", {}, a)))));
}

export function render(root, { route, store }) {
  const r = store.result;
  if (!r.incidents.length) {
    root.append(h("h1", {}, "No incidents"), h("p", { class: "empty" }, "Nothing in these logs matched a detection rule, so there is nobody to investigate."));
    return;
  }
  const chosen = r.incidents.find((i) => i.id === route.id) || r.incidents[0];
  root.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, plural(r.incidents.length, "incident")),
      h("p", {}, "An incident is everything one address did, across every log source, sorted by risk."))),
    h("div", { class: "split" },
      h("nav", { "aria-label": "Incidents" }, h("ul", { class: "inc-list" }, r.incidents.map((i) => listItem(i, i.id === chosen.id, r.tactic_order)))),
      detail(chosen, r)));
}
