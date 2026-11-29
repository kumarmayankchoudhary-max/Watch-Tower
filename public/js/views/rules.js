import { h, plural, sevTag, sourceName, mitreLink, num, announce } from "../dom.js";
import { runAnalysis, store } from "../api.js";

export const needsData = true;
export const title = "Rules";

function valueText(spec, value) {
  return spec.kind === "ports" ? value.join(", ") : String(value);
}

function parseValue(spec, text) {
  if (spec.kind === "ports") return text.split(",").map((p) => p.trim()).filter(Boolean).map(Number);
  return Number(text);
}

export function render(root, { navigate }) {
  const r = store.result, spec = r.config_spec;
  const draft = {};   // key -> text typed by the person
  for (const key of Object.keys(spec)) draft[key] = valueText(spec[key], r.config[key]);

  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const changedKeys = () => Object.keys(spec).filter((k) => !same(parseValue(spec[k], draft[k]), r.config[k]));
  const customKeys = () => Object.keys(spec).filter((k) => !same(r.config[k], spec[k].default));

  const message = h("p", { role: "status" });
  const runBar = h("div", { class: "runbar", hidden: true });
  const run = h("button", { class: "btn", type: "button" }, "Run again with these settings");
  const reset = h("button", { class: "btn quiet", type: "button" }, "Back to defaults");

  function refreshBar() {
    const changed = changedKeys().length, custom = customKeys().length;
    runBar.hidden = !changed && !custom;
    message.textContent = changed
      ? `${plural(changed, "setting")} changed. Run again to see what that does to the alerts.`
      : `Custom thresholds are in use for ${plural(custom, "setting")}.`;
    reset.hidden = !custom && !changed;
  }

  async function go(overrides) {
    run.disabled = reset.disabled = true;
    run.textContent = "Analysing";
    const error = await runAnalysis(store.source, overrides);
    if (error) {   // a successful run re-renders the page; on failure the bar stays and explains why
      run.disabled = reset.disabled = false;
      run.textContent = "Run again with these settings";
      message.textContent = error.message;
      message.className = "warn";
      announce(error.message);
    } else announce("Analysis finished with the new settings.");
  }
  run.addEventListener("click", () => {
    const overrides = {};
    for (const key of Object.keys(spec)) {
      const value = parseValue(spec[key], draft[key]);
      if (!same(value, spec[key].default)) overrides[key] = value;
    }
    go(overrides);
  });
  reset.addEventListener("click", () => go({}));
  runBar.append(message, run, reset);

  function field(key) {
    const s = spec[key];
    const input = h("input", { type: s.kind === "ports" ? "text" : "number", value: draft[key], id: `set-${key}`,
      ...(s.kind === "ports" ? { inputmode: "numeric", placeholder: "22, 3389" } : { min: s.min, max: s.max, step: 1, inputmode: "numeric" }),
      "aria-describedby": `set-${key}-help`,
      oninput: (e) => { draft[key] = e.target.value; message.className = ""; refreshBar(); } });
    return h("div", { class: `field${s.kind === "ports" ? " wide" : ""}` },
      h("label", { for: `set-${key}` }, h("span", {}, s.unit === "seconds" ? `${s.label} (seconds)` : s.label)),
      input, h("small", { id: `set-${key}-help` }, `${s.help} Allowed: ${s.kind === "ports" ? "1 to 65535" : `${num(s.min)} to ${num(s.max)}`}. Default ${valueText(s, s.default)}.`));
  }

  root.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, `${r.rules.length} detection rules`),
      h("p", {}, "Each rule maps to a MITRE ATT&CK technique. Thresholds can be changed to see what each one costs in missed attacks or extra noise."))),
    h("section", { class: "panel", "aria-label": "Rule list" },
      h("ul", { class: "rules" }, r.rules.map((rule) => h("li", { class: `sev-${rule.severity}` },
        h("div", {}, h("h2", { class: "h-item" }, rule.title), h("span", { class: "rid" }, `${rule.id}, ${sourceName(rule.source)}`)),
        h("p", {}, rule.detects),
        h("div", {}, sevTag(rule.severity), h("br"), h("span", { class: "muted" }, mitreLink(rule.mitre), rule.tactic && rule.tactic !== "Multiple" ? `, ${rule.tactic}` : "")),
        h("div", { class: "hits", title: "Alerts in the current data" }, rule.hits),
        rule.settings.length ? h("div", { class: "settings" }, rule.settings.map(field)) : null)))),
    runBar);
  refreshBar();
}
