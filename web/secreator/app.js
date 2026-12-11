"use strict";

// secreator page: sends name, type, the data rows and (to seal) the
// controller's certificate to POST /api/secreator/run, and shows the checks
// and the manifests with Copy and Save. Server data is shown with
// textContent only. Values live in the form only: nothing is stored.
//
// Tabs (/tabs.js): each tab is one Secret with its own form, Fill files,
// results and request counter, so a reply always lands in the tab that asked
// for it. Create names the tab after the Secret. Tabs live in memory only.

const rowTemplate = document.getElementById("row-template");
const bundleFileTemplate = document.getElementById("bundle-file-template");

const TLS = "kubernetes.io/tls";
const MAX_FILE = 1 << 20; // a Secret holds at most 1 MiB
const FILLED = ["tls.crt", "tls.key", "ca.crt"];

const T = makeTabs({
  bar: document.getElementById("tabs"),
  addButton: document.getElementById("tab-add"),
  panels: document.getElementById("panels"),
  template: document.getElementById("tab-template"),
  setup(tab, q) {
    Object.assign(tab, {
      form: q("pane"),
      nameInput: q("name"),
      namespace: q("namespace"),
      type: q("type"),
      rowsBox: q("rows"),
      seal: q("seal"),
      cert: q("cert"),
      certFile: q("cert-file"),
      scope: q("scope-select"),
      errorBox: q("error-box"),
      results: q("results"),
      bundle: q("bundle"),
      bundleInput: q("bundle-input"),
      bundleFile: q("bundle-file"),
      pasteList: q("paste-passwords"),
      bundleStatus: q("bundle-status"),
      bundleList: q("opened-files"),
      // rows: one object per data row; binary holds the base64 of a binary
      // file opened into it (the textarea then only names the file).
      rows: [],
      bundleFiles: [],
      pasteBoxes: [], // per pasted part: {el, password, shown}
    });
    wire(tab, q);
    addRow(tab);
  },
});

// wire connects one tab's controls.
function wire(tab, q) {
  const { form, type, cert, certFile, bundleInput, bundleFile } = tab;
  q("create").prepend(icon("run", 15));
  q("clear").prepend(icon("clear", 15));
  q("open-cert").prepend(icon("folder", 13));
  q("open-bundle").prepend(icon("folder", 13));

  form.addEventListener("submit", (e) => {
    e.preventDefault();
    run(tab);
  });
  form.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
      e.preventDefault();
      run(tab);
    }
  });

  q("add").addEventListener("click", () => addRow(tab).key.focus());

  // TLS needs tls.crt and tls.key (ca.crt is optional): their rows come
  // first; rows already there stay.
  type.addEventListener("change", () => {
    tab.bundle.hidden = type.value !== TLS;
    if (type.value !== TLS) return;
    const rows = tab.rows;
    for (const k of ["ca.crt", "tls.key", "tls.crt"]) {
      if (rows.some((r) => r.key.value.trim() === k)) continue;
      const empty = rows.find((r) => !r.key.value && !r.value.value && !r.binary);
      const r = empty || addRow(tab);
      r.key.value = k;
      tab.rowsBox.prepend(r.el);
      rows.splice(rows.indexOf(r), 1);
      rows.unshift(r);
    }
  });

  q("open-cert").addEventListener("click", () => certFile.click());
  // A binary certificate (DER) goes into the box as base64; the server
  // detects PEM, base64 and DER alike.
  certFile.addEventListener("change", async () => {
    const file = certFile.files[0];
    certFile.value = "";
    if (!file) return;
    if (file.size > MAX_FILE) {
      showError(tab, `${file.name} is larger than 1 MiB: not a sealing certificate.`);
      return;
    }
    showError(tab, "");
    const bytes = new Uint8Array(await file.arrayBuffer());
    const text = decodeText(bytes);
    cert.value = text === null ? toBase64(bytes) : text;
  });

  // Fill from files or paste (TLS): the server splits them (cerxplorer's
  // Save as PEM split) into tls.crt, tls.key (from the input with the
  // leaf's key) and ca.crt (its roots and every truststore's certificates),
  // which fill their rows. Opened files (several at once, e.g. keystore.p12
  // and truststore.p12) are held as given, binary ones as base64, and
  // listed in place of the paste box, each with its own password (empty:
  // the server uses the first given); × drops one, the box returns when
  // none is left. A pasted text of base64 blobs goes as one input per blob
  // (pasteParts), so each gets its own password box, listed under the box.
  // A password box shows only once the server says that input needs it
  // (needPassword), and stays until Clear or another pick (or a paste with
  // another number of blobs).
  q("open-bundle").addEventListener("click", () => bundleFile.click());
  bundleFile.addEventListener("change", async () => {
    const files = [...bundleFile.files];
    bundleFile.value = "";
    if (!files.length) return;
    const big = files.find((f) => f.size > MAX_FILE);
    if (big) {
      showError(tab, `Fill: ${big.name} is larger than 1 MiB, too large for a Secret.`);
      return;
    }
    setBundleFiles(tab, []);
    clearFilled(tab);
    const picked = [];
    for (const file of files) {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const text = decodeText(bytes);
      const f = text === null ? { input: toBase64(bytes), binary: true } : { input: text };
      const node = bundleFileTemplate.content.firstElementChild.cloneNode(true);
      node.querySelector(".file-name").textContent = `${file.name}, ${bytes.length} bytes`;
      f.name = file.name;
      f.password = node.querySelector(".file-password");
      f.password.hidden = true;
      f.password.setAttribute("aria-label", `Password of ${file.name}`);
      f.password.addEventListener("keydown", (e) => enterFills(tab, e));
      const remove = node.querySelector(".remove");
      remove.append(icon("clear", 13));
      remove.addEventListener("click", () => setBundleFiles(tab, tab.bundleFiles.filter((x) => x !== f)));
      f.el = node;
      picked.push(f);
    }
    setBundleFiles(tab, picked);
    fill(tab);
  });
  bundleInput.addEventListener("input", () => {
    if (pasteParts(bundleInput.value).length !== tab.pasteBoxes.length) setPasteBoxes(tab, 0);
  });
  q("fill").addEventListener("click", () => fill(tab));

  q("clear").addEventListener("click", () => {
    tab.seq++; // a reply still on its way is no longer wanted
    tab.nameInput.value = "";
    tab.namespace.value = "";
    type.value = "Opaque";
    cert.value = "";
    tab.scope.value = "strict";
    tab.seal.open = false;
    tab.bundle.hidden = true;
    tab.bundle.open = false;
    bundleInput.value = "";
    setBundleFiles(tab, []);
    tab.bundleStatus.textContent = "";
    tab.rows.splice(0).forEach((r) => r.el.remove());
    addRow(tab);
    showError(tab, "");
    tab.results.replaceChildren();
    T.resetName(tab);
    tab.nameInput.focus();
  });
}

// clearFilled empties the rows a Fill filled (tls.crt, tls.key, ca.crt),
// so values from earlier files never stay beside new ones.
function clearFilled(tab) {
  tab.bundleStatus.textContent = "";
  for (const r of tab.rows) {
    if (FILLED.includes(r.key.value.trim())) {
      setBinary(r, null);
      r.value.value = "";
    }
  }
}

// setBundleFiles shows the opened files (with their passwords) in place of
// the paste box and its passwords, or the box when there are none.
function setBundleFiles(tab, files) {
  tab.bundleFiles = files;
  tab.bundleList.replaceChildren(...files.map((f) => f.el));
  tab.bundleList.hidden = !files.length;
  tab.bundleInput.hidden = !!files.length;
  setPasteBoxes(tab, 0);
}

// pasteParts splits a paste as the server does (splitPaste, keep them
// alike): base64 blobs, each ending at an empty line or after a line that
// cannot be inside a wrapped blob (= padding, shorter than the blob's first
// line, or over 100 characters); PEM or a Secret (YAML, JSON) stays whole.
function pasteParts(text) {
  if (text.includes("-----BEGIN") || /[:{]/.test(text)) return [text];
  const parts = [];
  let cur = [];
  let width = 0;
  const close = () => {
    if (cur.length) parts.push(cur.join("\n"));
    cur = [];
  };
  for (let line of text.split("\n")) {
    line = line.trim();
    if (!line) {
      close();
      continue;
    }
    if (!cur.length) width = line.length;
    cur.push(line);
    if (line.length > 100 || line.endsWith("=") || line.length !== width) close();
  }
  close();
  return parts.length ? parts : [text];
}

// setPasteBoxes makes n hidden password boxes, one per pasted part.
function setPasteBoxes(tab, n) {
  tab.pasteBoxes = [];
  for (let i = 0; i < n; i++) {
    const node = bundleFileTemplate.content.firstElementChild.cloneNode(true);
    node.querySelector(".remove").remove();
    const label = n > 1 ? `pasted part #${i + 1}` : "pasted text";
    node.querySelector(".file-name").textContent = label;
    const password = node.querySelector(".file-password");
    password.setAttribute("aria-label", `Password of the ${label}`);
    password.hidden = false;
    password.addEventListener("keydown", (e) => enterFills(tab, e));
    tab.pasteBoxes.push({ el: node, password, shown: false });
  }
  showPasteBoxes(tab);
}

function showPasteBoxes(tab) {
  const shown = tab.pasteBoxes.filter((b) => b.shown);
  tab.pasteList.replaceChildren(...shown.map((b) => b.el));
  tab.pasteList.hidden = !shown.length;
}

function enterFills(tab, e) {
  if (e.key === "Enter") {
    e.preventDefault();
    fill(tab);
  }
}

async function fill(tab) {
  tab.bundleStatus.textContent = "";
  let inputs;
  if (tab.bundleFiles.length) {
    inputs = tab.bundleFiles.map((f) => ({ input: f.input, binary: f.binary, name: f.name, password: f.password.value || undefined }));
  } else {
    const parts = pasteParts(tab.bundleInput.value);
    if (parts.length !== tab.pasteBoxes.length) setPasteBoxes(tab, parts.length);
    inputs = parts.map((p, i) => ({ input: p, name: parts.length > 1 ? `part #${i + 1}` : undefined, password: tab.pasteBoxes[i].password.value || undefined }));
  }
  if (!inputs.some((i) => i.input.trim())) return;
  const req = { inputs };
  try {
    const res = await fetch("/api/secreator/split", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(req) });
    const f = JSON.parse(await res.text(), visibleText);
    if (f.error) {
      showError(tab, "Fill: " + f.error);
      let boxes;
      if (tab.bundleFiles.length) {
        boxes = (f.needPassword || []).map((i) => tab.bundleFiles[i - 1].password);
        boxes.forEach((b) => (b.hidden = false));
      } else {
        (f.needPassword || []).forEach((i) => (tab.pasteBoxes[i - 1].shown = true));
        showPasteBoxes(tab);
        boxes = (f.needPassword || []).map((i) => tab.pasteBoxes[i - 1].password);
      }
      const empty = boxes.find((b) => !b.value) || boxes[0];
      if (empty && tab === T.active) empty.focus();
      return;
    }
    showError(tab, "");
    const filled = [];
    for (const k of FILLED) {
      const r = tab.rows.find((r) => r.key.value.trim() === k) || addRow(tab);
      r.key.value = k;
      setBinary(r, null);
      r.value.value = f[k] || "";
      if (f[k]) filled.push(k);
    }
    tab.bundleStatus.textContent = "Filled " + filled.join(", ") + (f["ca.crt"] ? "" : "; no CA found: fill ca.crt or remove its row");
  } catch (err) {
    showError(tab, "Could not reach the local dvool process: " + err.message);
  }
}

// addRow adds an empty data row (at the end) to a tab and returns it.
function addRow(tab) {
  const node = rowTemplate.content.firstElementChild.cloneNode(true);
  const q = (cls) => node.querySelector("." + cls);
  const r = { el: node, key: q("key"), value: q("value"), binary: null };
  q("open").prepend(icon("folder", 13));
  q("remove").append(icon("clear", 13));
  q("open").addEventListener("click", () => q("file").click());
  q("file").addEventListener("change", async () => {
    const file = q("file").files[0];
    q("file").value = "";
    if (file) await loadFile(tab, r, file);
  });
  q("remove").addEventListener("click", () => {
    tab.rows.splice(tab.rows.indexOf(r), 1);
    node.remove();
    if (!tab.rows.length) addRow(tab);
  });
  tab.rowsBox.append(node);
  tab.rows.push(r);
  return r;
}

// loadFile puts a file into a row: text as it is, binary as base64 (the
// box then names the file and is read-only; another file or × replaces
// it). Text with \r is kept as binary too: a textarea turns CRLF into LF,
// and the value must stay byte for byte. The key defaults to the file name.
async function loadFile(tab, r, file) {
  if (file.size > MAX_FILE) {
    showError(tab, `${file.name} is larger than 1 MiB, the most Kubernetes stores in a Secret.`);
    return;
  }
  showError(tab, "");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const text = decodeText(bytes);
  if (!r.key.value.trim()) r.key.value = file.name;
  if (text === null || text.includes("\r")) {
    setBinary(r, toBase64(bytes), `binary file ${file.name}, ${bytes.length} bytes`);
  } else {
    setBinary(r, null);
    r.value.value = text;
  }
}

function setBinary(r, b64, note = "") {
  if (!b64 && !r.binary) return;
  r.binary = b64;
  r.value.readOnly = !!b64;
  r.value.classList.toggle("binary", !!b64);
  r.value.value = note;
}

function showError(tab, msg) {
  tab.errorBox.textContent = msg;
  tab.errorBox.hidden = !msg;
}

async function run(tab) {
  const mine = ++tab.seq;
  const { cert, results } = tab;
  const req = {
    name: tab.nameInput.value,
    namespace: tab.namespace.value || undefined,
    type: tab.type.value,
    data: tab.rows.map((r) => (r.binary ? { key: r.key.value, value: r.binary, binary: true } : { key: r.key.value, value: r.value.value })),
    sealCert: cert.value.trim() ? cert.value : undefined,
    scope: cert.value.trim() ? tab.scope.value : undefined,
  };
  results.classList.add("stale");
  try {
    const res = await fetch("/api/secreator/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(req),
    });
    const isJSON = (res.headers.get("Content-Type") || "").startsWith("application/json");
    const body = isJSON ? JSON.parse(await res.text(), visibleText) : (await res.text()).trim();
    if (mine !== tab.seq) return;
    results.classList.remove("stale");
    // The API always answers JSON; anything else is the server refusing the
    // request (e.g. guard.go's plain-text 403), so show its own words.
    if (!isJSON) {
      showError(tab, `Server answered HTTP ${res.status}` + (body ? ": " + body : ""));
      results.replaceChildren();
      return;
    }
    render(tab, body, req.name.trim());
  } catch (err) {
    if (mine !== tab.seq) return;
    results.classList.remove("stale");
    showError(tab, "Could not reach the local dvool process: " + err.message);
    results.replaceChildren();
  }
}

function render(tab, data, name) {
  const { results } = tab;
  results.replaceChildren();
  showError(tab, data.error || "");
  if (data.checks?.length) results.append(checksSection(data.checks));
  if (data.sealed) results.append(manifest(tab, "lock", "SealedSecret", "safe to commit: only the controller can unseal it", data.sealed, `sealed-${name}.yml`));
  if (data.secret) results.append(manifest(tab, "key", "Secret", "holds the values, base64-encoded, not encrypted", data.secret, `${name}.yml`));
  if (data.secret) T.autoName(tab, name);
}

function checksSection(checks) {
  const section = el("section", { class: "checks" });
  section.append(heading("ok", "Checks"));
  const tbody = el("tbody");
  checks.forEach((c) => {
    const tr = el("tr");
    const td = el("td");
    td.append(badge(c.status, c.result));
    tr.append(el("th", {}, c.name), td);
    tbody.append(tr);
  });
  const table = el("table", { class: "detail" });
  table.append(tbody);
  const wrap = el("div", { class: "table-wrap" });
  wrap.append(table);
  section.append(wrap);
  return section;
}

// manifest shows one YAML document with Copy and Save: the browser's save
// dialog (showSaveFilePicker: pick the folder, the name suggested as file),
// or a download named file where the browser has no such dialog.
function manifest(tab, iconName, title, note, yaml, file) {
  const section = el("section", { class: "manifest" });
  const h = heading(iconName, title);
  h.append(el("span", { class: "note" }, note));
  const pre = el("pre", { class: "yaml" }, yaml);
  const save = el("button", { class: "primary small save", type: "button" });
  save.append(icon("download", 13), document.createTextNode(`Save ${file}…`));
  const saved = el("span", { class: "note" });
  save.addEventListener("click", async () => {
    saved.textContent = "";
    if (!window.showSaveFilePicker) {
      const url = URL.createObjectURL(new Blob([yaml], { type: "application/yaml" }));
      const a = el("a", { href: url, download: file });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      return;
    }
    try {
      const handle = await window.showSaveFilePicker({
        suggestedName: file,
        types: [{ description: "YAML", accept: { "application/yaml": [".yml", ".yaml"] } }],
      });
      const w = await handle.createWritable();
      await w.write(yaml);
      await w.close();
      saved.textContent = "Saved " + handle.name;
    } catch (err) {
      if (err.name !== "AbortError") showError(tab, "Save: " + err.message); // AbortError: the dialog was cancelled
    }
  });
  const actions = el("div", { class: "actions" });
  actions.append(save, copyButton(pre), saved);
  section.append(h, actions, pre);
  return section;
}

// decodeText returns the file as text, or null for a binary file: valid
// UTF-8 without control characters other than tab and line breaks (as
// cerxplorer's decodeText).
function decodeText(bytes) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return null;
  }
  return /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(text) ? null : text;
}

function toBase64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

T.select(T.newTab());
T.active.nameInput.focus();
