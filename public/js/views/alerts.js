import { h, plural, sevTag, cap, sourceName, mitreLink, timeOf, SEVERITIES } from "../dom.js";

export const needsData = true;
export const title = "Alerts";

const filter = { sev: "all", source: "all", q: "" };   // kept between visits to the page

function row(a, open) {
  return h("li", {}, h("details", { id: `alert-${a.id}`, open: open ? true : null, class: `sev-${a.severity}` },
    h("summary", {},
      sevTag(a.severity),
      h("span", { class: "t" }, a.title, h("small", {}, `${a.rule}, ${a.id}`)),
      h("span", { class: "num" }, a.ip || "No address"),
      h("span", {}, sourceName(a.source)),
      h("span", { class: "num" }, timeOf(a.first_seen))),
    h("div", { class: "body" },
      h("p", {}, h("span", { class: "k" }, "What happened: "), a.description),
      h("p", {}, h("span", { class: "k" }, "What to do: "), a.recommendation),
      h("p", {}, h("span", { class: "k" }, "ATT&CK: "), mitreLink(a.mitre), a.tactic && a.tactic !== "Multiple" ? `, ${a.tactic}` : ""),
      h("p", {}, h("span", { class: "k" }, "Seen: "), `${a.first_seen.replace("T", " ")} to ${a.last_seen.slice(11)}, ${plural(a.count, "event")}`),
      a.evidence.length ? h("pre", { class: "evidence", tabindex: "0" }, a.evidence.join("\n")) : null)));
}

export function render(root, { route, store }) {
  const r = store.result;
  const list = h("ul", { class: "alerts" });
  const count = h("p", { class: "muted", role: "status" });

  function draw() {
    const q = filter.q.trim().toLowerCase();
    const rows = r.alerts.filter((a) => (filter.sev === "all" || a.severity === filter.sev)
      && (filter.source === "all" || a.source === filter.source)
      && (!q || [a.rule, a.title, a.ip, a.description, a.mitre, a.id].join(" ").toLowerCase().includes(q)));
    count.textContent = `${rows.length} of ${plural(r.alerts.length, "alert")}`;
    list.replaceChildren(...(rows.length ? rows.map((a) => row(a, a.id === route.id))
      : [h("li", { class: "empty" }, "No alerts match these filters.")]));
  }

  const select = (label, key, options) => h("label", { class: "field" }, h("span", {}, label),
    h("select", { onchange: (e) => { filter[key] = e.target.value; draw(); } },
      options.map(([value, text]) => h("option", { value, selected: filter[key] === value ? true : null }, text))));
  const sources = [...new Set(r.alerts.map((a) => a.source))];

  if (route.id) Object.assign(filter, { sev: "all", source: "all", q: "" });   // a direct link must show its alert
  root.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Alerts"),
      h("p", {}, "Every detection, most severe first. Open a row for the log lines behind it."))),
    h("section", { class: "panel", "aria-label": "Alert list" },
      h("div", { class: "filters" },
        select("Severity", "sev", [["all", "All severities"], ...SEVERITIES.map((s) => [s, cap(s)])]),
        select("Log source", "source", [["all", "All sources"], ...sources.map((s) => [s, sourceName(s)])]),
        h("label", { class: "field grow" }, h("span", {}, "Search"),
          h("input", { type: "search", value: filter.q, placeholder: "Rule, address or words from the description",
            oninput: (e) => { filter.q = e.target.value; draw(); } }))),
      count, list));
  draw();
  if (route.id) {
    const target = document.getElementById(`alert-${route.id}`);
    if (target) requestAnimationFrame(() => target.scrollIntoView({ block: "center" }));
  }
}
