// The operator's page. Text from the API is only ever added as text nodes,
// because agents choose parts of it, such as the paths in the audit log.

const TOKEN = "vanguard-lend-login";
const THEME = "theme";
const POLL_MS = 3000;
const LOG_STEP = 100;
const LOG_MAX = 1000;

// ---- DOM helpers

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "class") el.className = value;
    else if (key === "value" || key === "checked") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

const ICONS = {
  light: ["M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10z", "M12 1v2M12 21v2M4.2 4.2l1.4 1.4M18.4 18.4l1.4 1.4M1 12h2M21 12h2M4.2 19.8l1.4-1.4M18.4 5.6l1.4-1.4"],
  dark: ["M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z"],
  docs: ["M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z", "M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"],
  logout: ["M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4", "M16 17l5-5-5-5M21 12H9"],
  close: ["M18 6L6 18M6 6l12 12"],
  more: ["M12 5h.01M12 12h.01M12 19h.01"],
};

function icon(name) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  for (const d of ICONS[name]) {
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    svg.append(path);
  }
  return svg;
}

// prose turns `text in backquotes` into code elements.
function prose(text) {
  return String(text ?? "").split("`").map((part, i) => (i % 2 ? h("code", {}, part) : part));
}

function showError(el, message) {
  el.replaceChildren(...prose(message));
  el.hidden = false;
}

function button(label, { kind = "primary", ...props } = {}) {
  return h("button", { type: "button", class: `btn ${kind}`, ...props }, label);
}

function timeAgo(value) {
  const seconds = Math.round((Date.now() - new Date(value)) / 1000);
  const format = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  for (const [unit, size] of [["day", 86400], ["hour", 3600], ["minute", 60]]) {
    if (Math.abs(seconds) >= size) return format.format(-Math.trunc(seconds / size), unit);
  }
  return Math.abs(seconds) < 5 ? "just now" : format.format(-seconds, "second");
}

function time(value) {
  return h("span", { class: "muted", title: new Date(value).toLocaleString() }, timeAgo(value));
}

function toast(text) {
  document.querySelector(".toast")?.remove();
  const el = h("div", { class: "toast", role: "status" }, text);
  document.body.append(el);
  setTimeout(() => el.remove(), 4000);
}

// ---- API

class SignedOut extends Error {}

async function api(method, path, body, { raw = false, password } = {}) {
  const headers = {};
  if (password !== undefined) {
    const bytes = new TextEncoder().encode("operator:" + password);
    headers.Authorization = "Basic " + btoa(String.fromCharCode(...bytes));
  } else {
    headers.Authorization = "Bearer " + (sessionStorage.getItem(TOKEN) ?? "");
  }
  let resp;
  try {
    resp = await fetch(path, { method, headers, body: body === undefined || raw ? body : JSON.stringify(body), cache: "no-store" });
  } catch {
    throw new Error("The server does not answer. Start it with `vanguard lend ui`.");
  }
  const text = await resp.text();
  if (!resp.ok) {
    let message = resp.statusText;
    try { message = JSON.parse(text).error; } catch { /* not JSON */ }
    if (resp.status === 401 && password === undefined) throw new SignedOut(message);
    throw new Error(message);
  }
  if (raw || text === "") return text;
  return (resp.headers.get("Content-Type") ?? "").includes("json") ? JSON.parse(text) : text;
}

const seg = encodeURIComponent;

// ---- Dialogs and menus

function dialog(kind, title, body, { submit, onsubmit, danger } = {}) {
  const error = h("div", { class: "notice", role: "alert", hidden: true });
  const go = submit && h("button", { type: "submit", class: `btn ${danger ? "danger" : "primary"}` }, submit);
  const close = () => box.close();
  const form = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      if (!onsubmit) return close();
      go.disabled = true;
      error.hidden = true;
      try {
        await onsubmit();
        close();
      } catch (err) {
        if (err instanceof SignedOut) { close(); return signOut(err.message); }
        showError(error, err.message);
        error.scrollIntoView({ block: "nearest" });
      } finally {
        go.disabled = false;
      }
    },
  },
    h("div", { class: "dialog-head" }, h("h2", {}, title),
      h("button", { type: "button", class: "icon-button", "aria-label": "Close", onclick: close }, icon("close"))),
    h("div", { class: "dialog-body" }, body, error),
    h("div", { class: "dialog-foot" },
      h("button", { type: "button", class: "btn secondary", autofocus: kind === "modal", onclick: close }, submit ? "Cancel" : "Close"), go));
  const box = h("dialog", { class: kind, "aria-label": title }, form);
  // Secrets typed into a dialog must not stay in the document.
  box.addEventListener("close", () => box.remove());
  document.body.append(box);
  box.showModal();
  box.querySelector("[autofocus]")?.focus();
}

function confirmDelete(title, text, submit, onsubmit) {
  dialog("modal", title, h("p", { class: "muted" }, text), { submit, onsubmit, danger: true });
}

function menu(anchor, items) {
  const box = h("div", { class: "menu", popover: "auto", role: "menu" }, items.map((it) =>
    h("button", { type: "button", role: "menuitem", class: it.danger && "danger-text", onclick: () => { box.hidePopover(); it.onclick(); } }, it.label)));
  box.addEventListener("toggle", (e) => { if (e.newState === "closed") box.remove(); });
  document.body.append(box);
  box.showPopover();
  const at = anchor.getBoundingClientRect();
  // The policy forbids style attributes, not styles set through the DOM.
  box.style.left = `${Math.max(8, at.right - box.offsetWidth)}px`;
  box.style.top = `${Math.min(at.bottom + 4, innerHeight - box.offsetHeight - 8)}px`;
  box.querySelector("button").focus();
}

function rowMenu(name, items) {
  return h("button", {
    type: "button", class: "icon-button", "aria-label": `Actions for ${name}`, "aria-haspopup": "menu",
    onclick: (e) => { e.stopPropagation(); menu(e.currentTarget, items); },
  }, icon("more"));
}

// ---- Shared parts

function table(columns, rows, { empty, hint, onrow } = {}) {
  if (rows.length === 0) return h("div", { class: "empty" }, h("b", {}, empty), prose(hint));
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, columns.map((c) => h("th", { scope: "col" }, c.title)))),
    h("tbody", {}, rows.map((row) => h("tr", {
      class: onrow && "link", tabindex: onrow && "0",
      onclick: onrow && (() => onrow(row)),
      onkeydown: onrow && ((e) => { if (e.key === "Enter") onrow(row); }),
    }, columns.map((c) => h("td", { class: c.end && "end" }, c.cell(row))))))));
}

function heading(title, action) {
  return h("div", { class: "head" }, h("h1", {}, title), action);
}

let fieldCount = 0;
function field(label, input, help) {
  input.id = `f${++fieldCount}`;
  return h("div", { class: "field" }, h("label", { for: input.id }, label), input, help && h("p", { class: "help" }, prose(help)));
}

function input(props) {
  return h("input", { class: "input", autocomplete: "off", spellcheck: "false", ...props });
}

function choices(legend, type, name, options, selected, onchange) {
  return h("fieldset", {}, h("legend", { class: "legend" }, legend), h("div", { class: "chips" }, options.map(([value, label]) =>
    h("label", { class: "chip" }, h("input", { type, name, value, checked: selected.includes(value), onchange }), h("span", {}, label)))));
}

const words = (text) => text.split(/[\s,]+/).filter(Boolean);
const AUTH = { none: "Passthrough", bearer: "Bearer", basic: "Basic", header: "API key" };

// ---- Services

function refused(entries, rules) {
  const found = new Map();
  for (const e of entries) {
    if (e.reason !== "no_matching_rule" || e.scheme === "mongodb") continue;
    if (rules.some((r) => r.effect === "allow" && !r.database && r.hosts.includes(e.host) && r.schemes.includes(e.scheme) && (r.agents.includes(e.agent) || r.agents.includes("*")))) continue;
    const key = `${e.agent} ${e.scheme} ${e.host}`;
    const item = found.get(key) ?? { agent: e.agent, scheme: e.scheme, host: e.host, last: e.at, count: 0, methods: new Set() };
    item.count++;
    if (e.method !== "CONNECT") item.methods.add(e.method);
    found.set(key, item);
  }
  return [...found.values()];
}

// Changes a rule for a database. The database itself is part of the rule file.
function databaseSheet(rule) {
  const COMMANDS = ["find", "count", "distinct", "aggregate", "listIndexes", "listCollections"];
  const name = input({ value: rule.name, required: true, autofocus: true });
  const agents = input({ value: rule.agents.join(", "), required: true });
  const collections = h("textarea", { class: "input", rows: 3, required: true, spellcheck: "false" });
  collections.value = rule.collections.join("\n");
  const body = [
    field("Name", name, "Lowercase letters, digits, dot, dash and underscore."),
    field("Agents", agents, "Names used with `run --agent`. * means every agent."),
    choices("Access", "radio", "effect", [["allow", "Allow"], ["deny", "Deny"]], [rule.effect]),
    choices("Commands", "checkbox", "command", COMMANDS.map((c) => [c, c]).concat([["*", "Any"]]), rule.commands),
    field("Collections", collections, "One full name per line. * matches every collection except system ones."),
  ];
  const picked = (n) => body.flatMap((el) => [...el.querySelectorAll(`input[name=${n}]:checked`)]).map((el) => el.value);
  dialog("sheet", `Edit access to ${rule.database}`, body, {
    submit: "Save",
    onsubmit: async () => {
      const commands = picked("command");
      await api("PUT", `/v1/rules/items/${seg(rule.name)}`, {
        name: name.value.trim(), agents: words(agents.value), database: rule.database, commands: commands.includes("*") ? ["*"] : commands,
        collections: collections.value.split("\n").map((c) => c.trim()).filter(Boolean), effect: picked("effect")[0],
      });
      toast(`Saved ${name.value.trim()}`);
      render();
    },
  });
}

function serviceSheet(secrets, rule, seed = {}) {
  const r = rule ?? { name: "", agents: [seed.agent ?? ""], hosts: [seed.host ?? ""], schemes: [seed.scheme ?? "https"], methods: seed.methods ?? ["GET"], paths: [], effect: "allow" };
  const name = input({ value: r.name, placeholder: "github-read", required: true, autofocus: true });
  const agents = input({ value: r.agents.join(", "), placeholder: "coder", required: true });
  const hosts = input({ value: r.hosts.join(", "), placeholder: "api.github.com", required: true, class: "input mono" });
  const paths = h("textarea", { class: "input", rows: 3, required: true, placeholder: "/repos/my-org/*", spellcheck: "false" });
  paths.value = r.paths.join("\n");
  const type = h("select", { class: "input" }, Object.entries(AUTH).map(([value, label]) => h("option", { value }, label)));
  type.value = r.inject?.type ?? "none";
  const names = new Set([...secrets.map((s) => s.name), ...(r.inject ? [r.inject.secret] : [])]);
  const secret = h("select", { class: "input mono" }, [...names].map((n) => h("option", { value: n }, n)));
  if (r.inject) secret.value = r.inject.secret;
  const username = input({ value: r.inject?.username, placeholder: "oauth2" });
  const header = input({ value: r.inject?.header, placeholder: "X-Api-Key" });
  const prefix = input({ value: r.inject?.prefix, placeholder: "optional" });
  const secretField = field("Credential", secret, names.size === 0 ? "No credential is stored. Add one on the Credentials page first." : undefined);
  const usernameField = field("Username", username);
  const headerFields = h("div", { class: "pair" }, field("Header name", header), field("Prefix", prefix));
  const clear = h("p", { class: "warn" }, "Over HTTP anyone on the network path can read this credential. Use HTTPS if the server supports it.");
  const auth = h("div", { class: "group" }, field("Authentication", type, "What the proxy attaches. Passthrough forwards the request unchanged."), secretField, clear, usernameField, headerFields);

  const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"];
  const extra = r.methods.filter((m) => m !== "*" && !METHODS.includes(m));
  const body = [
    field("Name", name, "Lowercase letters, digits, dot, dash and underscore."),
    field("Agents", agents, "Names used with `run --agent`. * means every agent."),
    choices("Access", "radio", "effect", [["allow", "Allow"], ["deny", "Deny"]], [r.effect], () => sync()),
    field("Hosts", hosts, "api.example.com, *.example.com or host:8443"),
    choices("Scheme", "checkbox", "scheme", [["https", "HTTPS"], ["http", "HTTP"]], r.schemes, () => sync()),
    choices("Methods", "checkbox", "method", [...METHODS, ...extra].map((m) => [m, m]).concat([["*", "Any"]]), r.methods),
    field("Paths", paths, "One per line. End with * to match a prefix. /* matches everything."),
    auth,
  ];
  const picked = (n) => body.flatMap((el) => [...el.querySelectorAll(`input[name=${n}]:checked`)]).map((el) => el.value);
  function sync() {
    const kind = type.value;
    auth.hidden = picked("effect")[0] !== "allow";
    secretField.hidden = kind === "none";
    clear.hidden = kind === "none" || !picked("scheme").includes("http");
    usernameField.hidden = kind !== "basic";
    headerFields.hidden = kind !== "header";
  }
  type.addEventListener("change", sync);
  sync();

  dialog("sheet", rule ? "Edit service" : "Add service", body, {
    submit: rule ? "Save" : "Add service",
    onsubmit: async () => {
      const next = {
        name: name.value.trim(), agents: words(agents.value), hosts: words(hosts.value), schemes: picked("scheme"),
        methods: picked("method").includes("*") ? ["*"] : picked("method"),
        paths: paths.value.split("\n").map((p) => p.trim()).filter(Boolean), effect: picked("effect")[0],
      };
      if (next.schemes.length === 0) throw new Error("Choose at least one scheme.");
      if (next.effect === "allow" && type.value !== "none") {
        if (!secret.value) throw new Error("Add a credential first, or choose Passthrough.");
        next.inject = { type: type.value, secret: secret.value };
        if (type.value === "basic") next.inject.username = username.value.trim();
        if (type.value === "header") Object.assign(next.inject, { header: header.value.trim(), prefix: prefix.value });
      }
      await (rule ? api("PUT", `/v1/rules/items/${seg(rule.name)}`, next) : api("POST", "/v1/rules/items", next));
      toast(`Saved ${next.name}`);
      render();
    },
  });
}

async function services() {
  const [rules, secrets, entries] = await Promise.all([
    api("GET", "/v1/rules/items"), api("GET", "/v1/secrets"), api("GET", `/v1/audit?limit=${LOG_MAX}`)]);
  const found = refused(entries, rules);
  const edit = (r) => (r.database ? databaseSheet(r) : serviceSheet(secrets, r));
  return [
    heading("Services",
      button("Add service", { onclick: () => serviceSheet(secrets) })),
    found.length > 0 && h("details", { class: "found" },
      h("summary", {}, `${found.length} refused ${found.length === 1 ? "host" : "hosts"} in recent traffic`),
      h("ul", {}, found.map((f) => h("li", {},
        h("div", {}, h("div", { class: "mono break" }, f.host),
          h("div", { class: "muted" }, `${f.agent} · ${f.count} ${f.count === 1 ? "request" : "requests"} · ${timeAgo(f.last)}`)),
        button("Add as service", { kind: "secondary", onclick: () => serviceSheet(secrets, null, { ...f, methods: f.methods.size ? [...f.methods] : ["GET"] }) }))))),
    table([
      { title: "Service", cell: (r) => [h("button", { type: "button", class: "text-link", onclick: () => edit(r) }, r.name), h("div", { class: "mono muted" }, r.database ? `mongodb://${r.database}` : r.hosts.join(", "))] },
      { title: "Allows", cell: (r) => h("div", { class: "mono break" }, (r.commands ?? r.methods).join(" ").replace("*", "ANY"), " ", h("span", { class: "muted" }, (r.collections ?? r.paths).join("  "))) },
      { title: "Credential", cell: (r) => r.inject ? h("span", { class: "mono", title: AUTH[r.inject.type] }, r.inject.secret) : h("span", { class: "muted" }, "None") },
      { title: "Agents", cell: (r) => r.agents.map((a) => (a === "*" ? "All" : a)).join(", ") },
      { title: "Access", cell: (r) => r.effect === "allow" ? h("span", { class: "good" }, "Allow") : h("span", { class: "bad" }, "Deny") },
      { title: "", end: true, cell: (r) => rowMenu(r.name, [
        { label: "Edit", onclick: () => edit(r) },
        { label: "Delete", danger: true, onclick: () => confirmDelete("Delete service",
          r.effect === "allow" ? `Agents lose the access that "${r.name}" gives.` : `"${r.name}" stops blocking requests. Another rule may then allow them.`,
          "Delete", async () => { await api("DELETE", `/v1/rules/items/${seg(r.name)}`); toast(`Deleted ${r.name}`); render(); }) },
      ]) },
    ], rules, { empty: "No services configured", hint: "Every request is refused until you add a service." }),
  ];
}

// ---- Proposals

const STATES = { pending: ["Waiting", "warn"], allowed: ["Allowed", "good"], denied: ["Denied", "bad"], expired: ["Expired", "muted"] };
const target = (r) => `${r.schemes[0]}://${r.hosts[0]}${r.paths[0]}`;

function attached(inject) {
  if (!inject) return "None";
  if (inject.type === "basic") return `${inject.secret}, as the password of ${inject.username}`;
  if (inject.type === "header") return `${inject.secret}, in ${inject.header}: ${inject.prefix ?? ""}…`;
  return `${inject.secret}, in Authorization: Bearer …`;
}

function proposalSheet(p) {
  const alerts = [...p.warnings];
  if (p.missing_secret) alerts.unshift(`${p.rule.inject.secret} is not stored. Add it on the Credentials page before you allow this.`);
  const note = input({ placeholder: "optional" });
  const noteField = field("Note for the agent", note);
  const always = h("p", { class: "warn" }, `Every later session of ${p.rule.agents[0]} gets this access. It becomes the service ${p.rule.name}. Applying a rules.yaml from a project replaces it.`);
  const picked = () => decision.querySelector("input:checked")?.value;
  const sync = () => { noteField.hidden = picked() !== "deny"; always.hidden = picked() !== "always"; };
  const decision = choices("Decision", "radio", "decision", [["3600", "Allow 1 hour"], ["28800", "Allow 8 hours"], ["always", "Allow always"], ["deny", "Deny"]], [], sync);
  sync();
  dialog("sheet", "Review proposal", [
    h("div", { class: "request mono break" }, h("b", {}, p.rule.methods.join(", ")), " ", target(p.rule)),
    alerts.length > 0 && h("ul", { class: "notice list" }, alerts.map((text) => h("li", {}, text))),
    h("dl", { class: "facts" }, [["Agent", p.rule.agents[0]], ["Session", p.session], ["Credential", attached(p.rule.inject)], ["Asked", new Date(p.created_at).toLocaleString()], ["Agent's reason", p.reason]]
      .flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])),
    decision, always, noteField,
  ].filter(Boolean), {
    submit: "Confirm",
    onsubmit: async () => {
      const choice = picked();
      if (!choice) throw new Error("Choose a decision.");
      const path = `/v1/proposals/${seg(p.id)}`;
      if (choice === "deny") await api("POST", `${path}/deny`, { note: note.value });
      else await api("POST", `${path}/allow`, choice === "always" ? { always: true } : { ttl_seconds: Number(choice) });
      toast(choice === "deny" ? "Denied" : "Allowed");
      render();
    },
  });
}

async function proposals() {
  const list = (await api("GET", "/v1/proposals")).reverse();
  list.sort((a, b) => (b.state === "pending") - (a.state === "pending"));
  return [
    heading("Proposals"),
    table([
      { title: "Request", cell: (p) => [h("div", { class: "mono break" }, h("b", {}, p.rule.methods.join(", ")), " ", target(p.rule)), h("div", { class: "muted break" }, p.reason)] },
      { title: "Credential", cell: (p) => h("span", { class: p.rule.inject ? "mono" : "muted" }, p.rule.inject?.secret ?? "None") },
      { title: "Agent", cell: (p) => p.rule.agents[0] },
      { title: "State", cell: (p) => [h("span", { class: STATES[p.state][1] }, STATES[p.state][0]),
        p.state === "allowed" && h("div", { class: "muted" }, p.always ? "always" : `until ${new Date(p.expires_at).toLocaleTimeString([], { timeStyle: "short" })}`)].filter(Boolean) },
      { title: "", end: true, cell: (p) => {
        if (p.state === "pending") return button("Review", { kind: "secondary", onclick: () => proposalSheet(p) });
        if (p.state !== "allowed" || p.always) return "";
        return rowMenu(p.id, [{ label: "End access", danger: true, onclick: () => confirmDelete("End access", `"${p.rule.agents[0]}" loses this access now. Requests that are already open run to their end.`, "End access",
          async () => { await api("POST", `/v1/proposals/${seg(p.id)}/deny`, {}); toast("Access ended"); render(); }) }]);
      } },
    ], list, { empty: "No proposals", hint: "An agent that was refused can ask for access with `vanguard-lend request`." }),
  ];
}

// watch keeps the number of waiting proposals visible on every page.
let seen = "";
async function watch() {
  if (!sessionStorage.getItem(TOKEN) || document.hidden) return;
  let list;
  try {
    list = await api("GET", "/v1/proposals");
  } catch {
    return; // the page itself reports failures
  }
  const waiting = list.filter((p) => p.state === "pending").length;
  document.title = document.title.replace(/^\(\d+\) /, "");
  if (waiting) document.title = `(${waiting}) ${document.title}`;
  const count = document.querySelector(".sidebar .count");
  if (count) {
    count.textContent = waiting || "";
    count.hidden = !waiting;
  }
  const now = JSON.stringify(list);
  const busy = document.querySelector("dialog, .menu") || document.querySelector(".content")?.contains(document.activeElement);
  if (now === seen || busy) return;
  const first = seen === "";
  seen = now;
  if (!first && location.hash === "#proposals") render();
}

// ---- Credentials

function secretSheet(name) {
  const key = input({ value: name, placeholder: "GITHUB_TOKEN", required: true, readonly: Boolean(name), autofocus: !name, class: "input mono" });
  const value = input({ type: "password", placeholder: "Credential value", required: true, autofocus: Boolean(name), autocomplete: "new-password" });
  dialog("sheet", name ? "Replace value" : "Add credential", [
    field("Key", key, "Capital letters, digits and underscore."),
    field("Value", value, "It is encrypted in the vault. Nobody can read it back, so keep the original in a password manager."),
  ], {
    submit: name ? "Replace" : "Add credential",
    onsubmit: async () => {
      const k = key.value.trim();
      if (!name && (await api("GET", "/v1/secrets")).some((s) => s.name === k)) throw new Error(`${k} exists. Use "Replace value" in its menu.`);
      await api("PUT", `/v1/secrets/${seg(k)}`, { value: value.value });
      value.value = "";
      toast(`Stored ${k}`);
      render();
    },
  });
}

async function credentials() {
  const [secrets, rules] = await Promise.all([api("GET", "/v1/secrets"), api("GET", "/v1/rules/items")]);
  const users = (name) => rules.filter((r) => r.inject?.secret === name).map((r) => r.name);
  return [
    heading("Credentials",
      button("Add credential", { onclick: () => secretSheet() })),
    table([
      { title: "Key", cell: (s) => h("span", { class: "mono break" }, s.name) },
      { title: "Value", cell: () => h("span", { class: "muted", title: "Stored values cannot be read back" }, "••••••••") },
      { title: "Used by", cell: (s) => users(s.name).join(", ") || h("span", { class: "muted" }, "Not used") },
      { title: "Updated", cell: (s) => time(s.updated_at) },
      { title: "", end: true, cell: (s) => rowMenu(s.name, [
        { label: "Replace value", onclick: () => secretSheet(s.name) },
        { label: "Delete", danger: true, onclick: () => confirmDelete("Delete credential", `Permanently delete "${s.name}". This action cannot be undone.`, "Delete",
          async () => { await api("DELETE", `/v1/secrets/${seg(s.name)}`); toast(`Deleted ${s.name}`); render(); }) },
      ]) },
    ], secrets, { empty: "No credentials stored", hint: "Add one, then attach it to a service." }),
  ];
}

// ---- Logs

const logs = { filter: "all", limit: LOG_STEP, paused: false };
const FILTERS = {
  all: ["All", () => true],
  denied: ["Denied", (e) => e.decision === "deny"],
  errors: ["Errors", (e) => e.decision === "allow" && e.status >= 400],
};

function outcome(e) {
  if (e.decision === "deny") return h("span", { class: "bad" }, "Denied");
  if (!e.status) return h("span", { class: "muted" }, "—");
  return h("span", { class: `${e.status >= 500 ? "bad" : e.status >= 400 ? "warn" : e.status >= 200 && e.status < 300 ? "good" : ""}` }, String(e.status));
}

function logDetails(e) {
  const facts = [["Time", new Date(e.at).toLocaleString()], ["Agent", e.agent], ["Session", e.session], ["Method", e.method], ["Host", `${e.scheme}://${e.host}`],
    ["Path", e.path || "—"], ["Decision", e.decision], ["Reason", e.reason || "—"], ["Service", e.rule || "—"], ["Credential", e.secret || "—"], ["Status", e.status ? String(e.status) : "—"]];
  dialog("modal", "Request details", h("dl", { class: "facts" }, facts.flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)])));
}

async function logRows() {
  const entries = await api("GET", `/v1/audit?limit=${logs.limit}`);
  return h("div", {},
    h("div", { class: "filters" },
      Object.entries(FILTERS).map(([key, [label, match]]) =>
        h("button", { type: "button", class: "chip-button", "aria-pressed": String(logs.filter === key), onclick: () => { logs.filter = key; render(); } },
          label, h("span", {}, String(entries.filter(match).length)))),
      h("button", { type: "button", class: "live", onclick: () => { logs.paused = !logs.paused; render(); } },
        h("span", { class: `dot ${logs.paused ? "" : "on"}` }), logs.paused ? "Paused" : "Live")),
    table([
      { title: "Time", cell: (e) => time(e.at) },
      { title: "Method", cell: (e) => h("span", { class: "mono" }, e.method) },
      { title: "Endpoint", cell: (e) => [h("div", { class: "mono break" }, e.host), h("div", { class: "mono muted break" }, e.path || "—")] },
      { title: "Agent", cell: (e) => e.agent },
      { title: "Status", cell: outcome },
    ], entries.filter(FILTERS[logs.filter][1]), { empty: logs.filter === "all" ? "No requests yet" : "No matching requests", hint: "Requests that agents send through the proxy appear here.", onrow: logDetails }),
    entries.length === logs.limit && logs.limit < LOG_MAX && h("div", { class: "after-table" },
      button("Load more", { kind: "secondary", onclick: () => { logs.limit = Math.min(LOG_MAX, logs.limit + 4 * LOG_STEP); render(); } })));
}

async function logsPage() {
  let rows = await logRows();
  poll(async () => {
    // Redrawing would drop the keyboard focus, and nobody sees a hidden tab.
    if (logs.paused || document.hidden || document.querySelector("dialog") || rows.contains(document.activeElement)) return;
    const next = await logRows();
    rows.replaceWith(next);
    rows = next;
  });
  return [
    heading("Logs"),
    rows,
  ];
}

// ---- Agents and sessions

async function agents() {
  const [rules, sessions, entries] = await Promise.all([api("GET", "/v1/rules/items"), api("GET", "/v1/sessions"), api("GET", `/v1/audit?limit=${LOG_MAX}`)]);
  const names = [...new Set([...rules.flatMap((r) => r.agents), ...sessions.map((s) => s.agent)])].filter((a) => a !== "*").sort();
  return [
    heading("Agents"),
    table([
      { title: "Name", cell: (a) => h("b", {}, a) },
      { title: "Status", cell: (a) => {
        const live = sessions.filter((s) => s.agent === a).length;
        return live ? h("span", { class: "good" }, live === 1 ? "Active" : `Active · ${live} sessions`) : h("span", { class: "muted" }, "Idle");
      } },
      { title: "Services", cell: (a) => rules.filter((r) => r.agents.includes(a) || r.agents.includes("*")).map((r) => r.name).join(", ") || h("span", { class: "muted" }, "None") },
      { title: "Last request", cell: (a) => { const e = entries.find((x) => x.agent === a); return e ? time(e.at) : h("span", { class: "muted" }, "—"); } },
    ], names, { empty: "No agents yet", hint: "Name an agent in a service, then start it with `vanguard lend run --agent NAME`." }),
  ];
}

async function sessionsPage() {
  const sessions = await api("GET", "/v1/sessions");
  return [
    heading("Sessions"),
    table([
      { title: "Agent", cell: (s) => h("b", {}, s.agent) },
      { title: "ID", cell: (s) => h("span", { class: "mono muted" }, s.id) },
      { title: "Started", cell: (s) => time(s.created_at) },
      { title: "Expires", cell: (s) => time(s.expires_at) },
      { title: "", end: true, cell: (s) => rowMenu(s.id, [{ label: "Revoke", danger: true, onclick: () => confirmDelete("Revoke session",
        `"${s.agent}" loses access now and its open requests end. A new run can start another session.`, "Revoke",
        async () => { await api("DELETE", `/v1/sessions/${seg(s.id)}`); toast("Session revoked"); render(); }) }]) },
    ], sessions, { empty: "No live sessions", hint: "Start an agent with `vanguard lend run`." }),
  ];
}

// ---- Settings

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text]));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function settings() {
  const [health, file] = await Promise.all([api("GET", "/v1/health"), api("GET", "/v1/rules", undefined, { raw: true })]);
  const editor = h("textarea", { class: "input", rows: 18, spellcheck: "false", "aria-label": "Rule file" });
  editor.value = file;
  const error = h("div", { class: "notice", role: "alert", hidden: true });
  const apply = button("Apply", { onclick: async () => {
    error.hidden = true;
    apply.disabled = true;
    try {
      const { rules } = await api("PUT", "/v1/rules", editor.value, { raw: true }).then(JSON.parse);
      toast(`Applied ${rules} ${rules === 1 ? "rule" : "rules"}`);
    } catch (err) {
      if (err instanceof SignedOut) return signOut(err.message);
      showError(error, err.message);
    } finally {
      apply.disabled = false;
    }
  } });
  return [
    heading("Settings"),
    h("section", { class: "card" }, h("h2", {}, "Server"), h("dl", { class: "facts" },
      [["Version", health.version], ["API", location.host], ["Proxy", health.proxy_addr], ["Rules", String(health.rules)], ["Live sessions", String(health.sessions)]]
        .flatMap(([k, v]) => [h("dt", {}, k), h("dd", { class: "mono" }, v)])),
      h("div", { class: "actions" }, button("Download CA certificate", { kind: "secondary", onclick: async () => download("vanguard-lend-ca.pem", await api("GET", "/v1/ca")) }))),
    h("section", { class: "card" }, h("h2", {}, "Rule file"),
      h("p", { class: "muted" }, "The rules in force. Changes on the Services page land here, not in a rules.yaml in your project. Download the file to update that copy."),
      editor, error,
      h("div", { class: "actions" }, apply, button("Download", { kind: "secondary", onclick: () => download("rules.yaml", editor.value) }))),
    h("section", { class: "card" }, h("h2", {}, "Stop the server"),
      h("p", { class: "muted" }, prose("Agents lose access and this page stops working. The next `vanguard lend` command starts the server again.")),
      h("div", { class: "actions" }, button("Stop server", { kind: "danger", onclick: () => confirmDelete("Stop the server",
        `${health.sessions} live ${health.sessions === 1 ? "session ends" : "sessions end"}.`, "Stop server",
        async () => { await api("POST", "/v1/shutdown"); sessionStorage.removeItem(TOKEN); loginPage("The server has stopped. Start it with `vanguard lend ui`."); }) }))),
  ];
}

// ---- Frame

const PAGES = {
  services: ["Services", services],
  proposals: ["Proposals", proposals],
  credentials: ["Credentials", credentials],
  logs: ["Logs", logsPage],
  agents: ["Agents", agents],
  sessions: ["Sessions", sessionsPage],
  settings: ["Settings", settings],
};
const root = document.getElementById("root");
let timer;
let drawing = 0;

function poll(task) {
  clearInterval(timer);
  const mine = drawing;
  timer = setInterval(async () => {
    try {
      if (mine === drawing) await task();
    } catch (err) {
      if (err instanceof SignedOut) signOut(err.message); // other failures may pass
    }
  }, POLL_MS);
}

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
}

function themeButton() {
  const next = () => (document.documentElement.dataset.theme === "light" ? "dark" : "light");
  const el = h("button", { type: "button", class: "icon-button", title: "Change theme", "aria-label": "Change theme", onclick: () => {
    setTheme(next());
    localStorage.setItem(THEME, document.documentElement.dataset.theme);
    el.replaceChildren(icon(next()));
  } }, icon(next()));
  return el;
}

function brand() {
  return h("a", { class: "brand", href: "#services" }, h("img", { src: "/ui/logo.svg", alt: "" }), "vanguard-lend");
}

function sidebar(current) {
  return h("nav", { class: "sidebar", "aria-label": "Pages" }, brand(),
    Object.entries(PAGES).map(([key, [title]]) =>
      h("a", { class: key === "settings" ? "link last" : "link", href: `#${key}`, "aria-current": key === current && "page" }, title, key === "proposals" && h("span", { class: "count", hidden: true }))),
    h("div", { class: "tools" },
      themeButton(),
      h("a", { class: "icon-button", href: "https://github.com/vanguard-lint/vanguard-lend#readme", target: "_blank", rel: "noopener noreferrer", title: "Docs", "aria-label": "Docs" }, icon("docs")),
      h("button", { type: "button", class: "icon-button", title: "Log out", "aria-label": "Log out", onclick: async () => {
        try { await api("DELETE", "/v1/login"); } catch { /* the login has ended either way */ }
        signOut();
      } }, icon("logout"))));
}

function signOut(message) {
  sessionStorage.removeItem(TOKEN);
  loginPage(message);
}

function loginPage(message) {
  drawing++;
  clearInterval(timer);
  document.title = "Log in · Vanguard Lend";
  const password = input({ type: "password", required: true, autocomplete: "current-password" });
  const error = h("div", { class: "notice", role: "alert", hidden: !message }, prose(message));
  const go = h("button", { type: "submit", class: "btn primary" }, "Log in");
  root.replaceChildren(h("main", { class: "login" }, h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      go.disabled = true;
      try {
        const { token } = await api("POST", "/v1/login", undefined, { password: password.value });
        password.value = "";
        sessionStorage.setItem(TOKEN, token);
        render();
      } catch (err) {
        showError(error, err.message);
        go.disabled = false;
        password.select();
      }
    },
  },
    brand(), field("Operator password", password), error, go)));
  password.focus();
}

async function render() {
  if (!sessionStorage.getItem(TOKEN)) return loginPage();
  const mine = ++drawing;
  clearInterval(timer);
  const key = Object.hasOwn(PAGES, location.hash.slice(1)) ? location.hash.slice(1) : "services";
  const [title, page] = PAGES[key];
  document.title = `${title} · Vanguard Lend`;
  let content;
  try {
    content = await page();
  } catch (err) {
    if (mine !== drawing) return;
    if (err instanceof SignedOut) return signOut(err.message);
    content = [heading(title), h("div", { class: "notice", role: "alert" }, prose(err.message))];
  }
  if (mine !== drawing) return; // another page was opened meanwhile
  root.replaceChildren(h("div", { class: "page" }, sidebar(key), h("main", { class: "content" }, content.filter(Boolean))));
  document.querySelector(".sidebar [aria-current]").scrollIntoView({ block: "nearest", inline: "nearest" });
  watch();
}

setTheme(localStorage.getItem(THEME) === "light" ? "light" : "dark");
window.addEventListener("hashchange", render);
document.addEventListener("visibilitychange", watch);
setInterval(watch, POLL_MS);
render();
