import { h, num, plural, sourceName, announce, isLocal } from "../dom.js";
import { runAnalysis, store } from "../api.js";

export const needsData = false;
export const title = "Analyze data";

// kept between visits so a picked file or a chosen seed is not lost
const form = { files: [], seed: "42", hours: "6", busy: false };
const HOURS = [5, 6, 8, 12, 24];

const FORMATS = [
  ["SSH logins (auth.log)", "2026-11-27T08:00:05 sshd[4021]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2\n2026-11-27T08:03:15 sshd[4090]: Accepted password for admin from 203.0.113.45 port 51302 ssh2"],
  ["Web access (web_access.log)", '203.0.113.99 - - [27/Nov/2026:12:30:00 +0000] "GET /products?id=1+UNION+SELECT+1 HTTP/1.1" 200 512 "-" "sqlmap/1.7"'],
  ["Firewall (firewall.log)", "2026-11-27T12:00:00 DROP SRC=192.0.2.77 DST=10.0.0.5 PROTO=TCP DPT=445"],
  ["Cloud audit (cloud_audit.jsonl), one JSON object per line", '{"eventTime":"2026-11-27T08:13:00Z","eventName":"StopLogging","sourceIPAddress":"203.0.113.45","userIdentity":{"type":"Root","userName":"root"}}'],
];

function fileTable(details) {
  return h("div", { class: "scroll" }, h("table", { class: "tbl" },
    h("thead", {}, h("tr", {}, h("th", {}, "File"), h("th", {}, "Read as"), h("th", { class: "r" }, "Events"), h("th", { class: "r" }, "Lines skipped"))),
    h("tbody", {}, details.map((d) => h("tr", {},
      h("td", {}, d.name),
      h("td", {}, d.source ? `${sourceName(d.source)} log` : h("span", { class: "warn" }, "Not recognised")),
      h("td", { class: "r num" }, num(d.parsed)),
      h("td", { class: "r num" }, d.skipped ? h("span", { class: "warn" }, num(d.skipped)) : "0"))))));
}

export function render(root, { navigate }) {
  const error = store.error;
  const bad = h("div", { class: "notice bad", role: "alert", hidden: !error });
  function showError(err) {
    bad.hidden = !err;
    if (!err) return bad.replaceChildren();
    bad.replaceChildren(h("strong", {}, "That did not work. "), err.message,
      err.data && err.data.file_details ? fileTable(err.data.file_details) : null);
    announce(err.message);
  }
  showError(error);

  async function go(source) {
    form.busy = true;
    refresh();
    const err = await runAnalysis(source, {});
    form.busy = false;
    if (err) { showError(err); refresh(); }
    else navigate("#/overview");
  }

  // ---- sample data ----
  const seed = h("input", { type: "number", id: "seed", min: 0, max: 99999, step: 1, value: form.seed, inputmode: "numeric",
    oninput: (e) => { form.seed = e.target.value; } });
  const hours = h("select", { id: "hours", onchange: (e) => { form.hours = e.target.value; } },
    HOURS.map((n) => h("option", { value: n, selected: String(n) === form.hours ? true : null }, `${n} hours`)));
  const sample = h("button", { class: "btn", type: "button", onclick: () => {
    if (!seed.reportValidity()) return;
    go({ kind: "demo", seed: Number(form.seed), hours: Number(form.hours) });
  } }, "Load sample data");
  const dice = h("button", { class: "btn quiet", type: "button", onclick: () => { form.seed = String(Math.floor(Math.random() * 100000)); seed.value = form.seed; } }, "Random seed");

  // ---- own files ----
  const picked = h("ul", { class: "picked" });
  const go2 = h("button", { class: "btn", type: "button", onclick: async () => {
    const files = {};
    for (const f of form.files) files[f.name] = await f.text();
    go({ kind: "files", files });
  } });
  const input = h("input", { type: "file", multiple: true, id: "files", accept: ".log,.txt,.jsonl,.json,text/plain,application/json",
    onchange: (e) => add(e.target.files) });
  const drop = h("label", { class: "dropzone", for: "files" },
    h("strong", {}, "Choose log files or drop them here"),
    h("span", { class: "muted" }, "SSH auth, web access, firewall and cloud audit logs. Any file names work; the type is detected from the content."),
    input);
  for (const evt of ["dragenter", "dragover"]) drop.addEventListener(evt, (e) => { e.preventDefault(); drop.classList.add("over"); });
  for (const evt of ["dragleave", "drop"]) drop.addEventListener(evt, (e) => { e.preventDefault(); drop.classList.remove("over"); });
  drop.addEventListener("drop", (e) => add(e.dataTransfer.files));

  function add(list) {
    for (const f of list) if (!form.files.some((x) => x.name === f.name && x.size === f.size)) form.files.push(f);
    input.value = "";
    refresh();
  }
  function refresh() {
    picked.replaceChildren(...form.files.map((f, i) => h("li", {},
      h("span", {}, h("span", { class: "fname" }, f.name), h("span", { class: "muted" }, `  ${num(Math.ceil(f.size / 1024))} KB`)),
      h("button", { class: "btn quiet small", type: "button", disabled: form.busy ? true : null, "aria-label": `Remove ${f.name}`,
        onclick: () => { form.files.splice(i, 1); refresh(); } }, "Remove"))));
    const total = form.files.reduce((s, f) => s + f.size, 0);
    go2.disabled = form.busy || !form.files.length;
    go2.textContent = form.busy ? "Analysing" : form.files.length ? `Analyse ${plural(form.files.length, "file")}` : "Analyse files";
    sample.disabled = form.busy;
    big.hidden = isLocal() || total < 3.5 * 1024 * 1024;
  }
  const big = h("p", { class: "notice", hidden: true }, "This hosted copy accepts about 4 MB per request. Run the project locally for larger logs.");

  root.append(
    h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Analyze data"),
      h("p", {}, store.result ? `Showing: ${store.result.dataset.label}. Load something else below.` : "Nothing is loaded yet. Start with sample data or your own logs."))),
    bad,
    h("div", { class: "cols" },
      h("section", { class: "panel", "aria-labelledby": "own-h" },
        h("h2", { id: "own-h" }, "Your own logs"),
        h("p", { class: "hint" }, isLocal() ? "Files are analysed on this computer and are not saved." : "Files are sent to this site for analysis and are not saved."),
        drop, picked, big, h("div", { class: "row" }, go2)),
      h("section", { class: "panel", "aria-labelledby": "demo-h" },
        h("h2", { id: "demo-h" }, "Sample data"),
        h("p", { class: "hint" }, "Generated logs with normal traffic and a scripted attack. A different seed changes the background noise; the attacks stay the same, so the same rules should still find them."),
        h("div", { class: "row" },
          h("label", { class: "field" }, h("span", {}, "Seed"), seed),
          h("label", { class: "field" }, h("span", {}, "Length"), hours), sample, dice))),
    h("section", { class: "panel", "aria-labelledby": "fmt-h" },
      h("h2", { id: "fmt-h" }, "Supported formats"),
      h("p", { class: "hint" }, "A line that does not match is skipped and counted, never fatal. Timestamps can be ISO 8601 or the Apache and nginx style."),
      h("div", { class: "formats" }, FORMATS.map(([name, sample_]) => h("div", {}, h("h3", {}, name), h("pre", { class: "evidence", tabindex: "0" }, sample_))))),
    store.result && store.result.summary.file_details.length
      ? h("section", { class: "panel", "aria-labelledby": "cur-h" }, h("h2", { id: "cur-h" }, "Currently loaded"), fileTable(store.result.summary.file_details)) : null);
  refresh();
}
