"use strict";

// secreator page: sends name, type, the data rows and (to seal) the
// controller's certificate to POST /api/secreator/run, and shows the checks
// and the manifests with Copy and Save. Server data is shown with
// textContent only. Values live in the form only: nothing is stored.

const form = document.getElementById("form");
const nameInput = document.getElementById("name");
const namespace = document.getElementById("namespace");
const type = document.getElementById("type");
const rowsBox = document.getElementById("rows");
const rowTemplate = document.getElementById("row-template");
const seal = document.getElementById("seal");
const cert = document.getElementById("cert");
const certFile = document.getElementById("cert-file");
const scope = document.getElementById("scope");
const errorBox = document.getElementById("error");
const results = document.getElementById("results");

const TLS = "kubernetes.io/tls";
const MAX_FILE = 1 << 20; // a Secret holds at most 1 MiB

// Runs are numbered; only the reply to the latest one is shown, and Clear
// drops a pending one.
let seq = 0;

// rows: one object per data row; binary holds the base64 of a binary file
// opened into it (the textarea then only names the file).
const rows = [];

document.getElementById("create").prepend(icon("run", 15));
document.getElementById("clear").prepend(icon("clear", 15));
document.getElementById("open-cert").prepend(icon("folder", 13));

form.addEventListener("submit", (e) => {
  e.preventDefault();
  run();
});
form.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    run();
  }
});

document.getElementById("add").addEventListener("click", () => addRow().key.focus());

// TLS needs tls.crt and tls.key (ca.crt is optional): their rows come
// first; rows already there stay.
type.addEventListener("change", () => {
  bundle.hidden = type.value !== TLS;
  if (type.value !== TLS) return;
  for (const k of ["ca.crt", "tls.key", "tls.crt"]) {
    if (rows.some((r) => r.key.value.trim() === k)) continue;
    const empty = rows.find((r) => !r.key.value && !r.value.value && !r.binary);
    const r = empty || addRow();
    r.key.value = k;
    rowsBox.prepend(r.el);
    rows.splice(rows.indexOf(r), 1);
    rows.unshift(r);
  }
});

document.getElementById("open-cert").addEventListener("click", () => certFile.click());
// A binary certificate (DER) goes into the box as base64; the server
// detects PEM, base64 and DER alike.
certFile.addEventListener("change", async () => {
  const file = certFile.files[0];
  certFile.value = "";
  if (!file) return;
  if (file.size > MAX_FILE) {
    showError(`${file.name} is larger than 1 MiB: not a sealing certificate.`);
    return;
  }
  showError("");
  const bytes = new Uint8Array(await file.arrayBuffer());
  const text = decodeText(bytes);
  cert.value = text === null ? toBase64(bytes) : text;
});

// Fill from files or paste (TLS): the server splits them (cerxplorer's
// Save as PEM split) into tls.crt, tls.key (from the input with the leaf's
// key) and ca.crt (its roots and every truststore's certificates), which
// fill their rows. Opened files (several at once, e.g. keystore.p12 and
// truststore.p12) are held as given, binary ones as base64, and listed in
// place of the paste box, each with its own password (empty: the server
// uses the first given); × drops one, the box returns when none is left.
// A pasted text of base64 blobs (an empty line between) goes as one input
// per blob, so each gets its own password box, listed under the box.
// A password box shows only once the server says that input needs it
// (needPassword), and stays until Clear or another pick (or a paste with
// another number of blobs).
const bundle = document.getElementById("bundle");
const bundleInput = document.getElementById("bundle-input");
const bundleFile = document.getElementById("bundle-file");
const pasteList = document.getElementById("paste-passwords");
const bundleStatus = document.getElementById("bundle-status");
const bundleList = document.getElementById("bundle-files");
const bundleFileTemplate = document.getElementById("bundle-file-template");
let bundleFiles = [];
let pasteBoxes = []; // per pasted part: {el, password, shown}
document.getElementById("open-bundle").prepend(icon("folder", 13));
document.getElementById("open-bundle").addEventListener("click", () => bundleFile.click());
bundleFile.addEventListener("change", async () => {
  const files = [...bundleFile.files];
  bundleFile.value = "";
  if (!files.length) return;
  const big = files.find((f) => f.size > MAX_FILE);
  if (big) {
    showError(`Fill: ${big.name} is larger than 1 MiB, too large for a Secret.`);
    return;
  }
  setBundleFiles([]);
  clearFilled();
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
    f.password.addEventListener("keydown", enterFills);
    const remove = node.querySelector(".remove");
    remove.append(icon("clear", 13));
    remove.addEventListener("click", () => setBundleFiles(bundleFiles.filter((x) => x !== f)));
    f.el = node;
    bundleFiles.push(f);
  }
  setBundleFiles(bundleFiles);
  fill();
});

// clearFilled empties the rows a Fill filled (tls.crt, tls.key, ca.crt),
// so values from earlier files never stay beside new ones.
function clearFilled() {
  bundleStatus.textContent = "";
  for (const r of rows) {
    if (["tls.crt", "tls.key", "ca.crt"].includes(r.key.value.trim())) {
      setBinary(r, null);
      r.value.value = "";
    }
  }
}

// setBundleFiles shows the opened files (with their passwords) in place of
// the paste box and its passwords, or the box when there are none.
function setBundleFiles(files) {
  bundleFiles = files;
  bundleList.replaceChildren(...files.map((f) => f.el));
  bundleList.hidden = !files.length;
  bundleInput.hidden = !!files.length;
  setPasteBoxes(0);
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
function setPasteBoxes(n) {
  pasteBoxes = [];
  for (let i = 0; i < n; i++) {
    const node = bundleFileTemplate.content.firstElementChild.cloneNode(true);
    node.querySelector(".remove").remove();
    const label = n > 1 ? `pasted part #${i + 1}` : "pasted text";
    node.querySelector(".file-name").textContent = label;
    const password = node.querySelector(".file-password");
    password.setAttribute("aria-label", `Password of the ${label}`);
    password.hidden = false;
    password.addEventListener("keydown", enterFills);
    pasteBoxes.push({ el: node, password, shown: false });
  }
  showPasteBoxes();
}

function showPasteBoxes() {
  const shown = pasteBoxes.filter((b) => b.shown);
  pasteList.replaceChildren(...shown.map((b) => b.el));
  pasteList.hidden = !shown.length;
}
bundleInput.addEventListener("input", () => {
  if (pasteParts(bundleInput.value).length !== pasteBoxes.length) setPasteBoxes(0);
});

function enterFills(e) {
  if (e.key === "Enter") {
    e.preventDefault();
    fill();
  }
}
document.getElementById("fill").addEventListener("click", fill);

async function fill() {
  bundleStatus.textContent = "";
  let inputs;
  if (bundleFiles.length) {
    inputs = bundleFiles.map((f) => ({ input: f.input, binary: f.binary, name: f.name, password: f.password.value || undefined }));
  } else {
    const parts = pasteParts(bundleInput.value);
    if (parts.length !== pasteBoxes.length) setPasteBoxes(parts.length);
    inputs = parts.map((p, i) => ({ input: p, name: parts.length > 1 ? `part #${i + 1}` : undefined, password: pasteBoxes[i].password.value || undefined }));
  }
  if (!inputs.some((i) => i.input.trim())) return;
  const req = { inputs };
  try {
    const res = await fetch("/api/secreator/split", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(req) });
    const f = JSON.parse(await res.text(), visibleText);
    if (f.error) {
      showError("Fill: " + f.error);
      let boxes;
      if (bundleFiles.length) {
        boxes = (f.needPassword || []).map((i) => bundleFiles[i - 1].password);
        boxes.forEach((b) => (b.hidden = false));
      } else {
        (f.needPassword || []).forEach((i) => (pasteBoxes[i - 1].shown = true));
        showPasteBoxes();
        boxes = (f.needPassword || []).map((i) => pasteBoxes[i - 1].password);
      }
      const empty = boxes.find((b) => !b.value) || boxes[0];
      if (empty) empty.focus();
      return;
    }
    showError("");
    const filled = [];
    for (const k of ["tls.crt", "tls.key", "ca.crt"]) {
      const r = rows.find((r) => r.key.value.trim() === k) || addRow();
      r.key.value = k;
      setBinary(r, null);
      r.value.value = f[k] || "";
      if (f[k]) filled.push(k);
    }
    bundleStatus.textContent = "Filled " + filled.join(", ") + (f["ca.crt"] ? "" : "; no CA found: fill ca.crt or remove its row");
  } catch (err) {
    showError("Could not reach the local dvool process: " + err.message);
  }
}

document.getElementById("clear").addEventListener("click", () => {
  seq++;
  nameInput.value = "";
  namespace.value = "";
  type.value = "Opaque";
  cert.value = "";
  scope.value = "strict";
  seal.open = false;
  bundle.hidden = true;
  bundle.open = false;
  bundleInput.value = "";
  setBundleFiles([]);
  bundleStatus.textContent = "";
  rows.splice(0).forEach((r) => r.el.remove());
  addRow();
  showError("");
  results.replaceChildren();
  nameInput.focus();
});

// addRow adds an empty data row (at the end) and returns it.
function addRow() {
  const node = rowTemplate.content.firstElementChild.cloneNode(true);
  const q = (cls) => node.querySelector("." + cls);
  const r = { el: node, key: q("key"), value: q("value"), binary: null };
  q("open").prepend(icon("folder", 13));
  q("remove").append(icon("clear", 13));
  q("open").addEventListener("click", () => q("file").click());
  q("file").addEventListener("change", async () => {
    const file = q("file").files[0];
    q("file").value = "";
    if (file) await loadFile(r, file);
  });
  q("remove").addEventListener("click", () => {
    rows.splice(rows.indexOf(r), 1);
    node.remove();
    if (!rows.length) addRow();
  });
  rowsBox.append(node);
  rows.push(r);
  return r;
}

// loadFile puts a file into a row: text as it is, binary as base64 (the
// box then names the file and is read-only; another file or × replaces it). Text with \r is kept as binary too: a textarea
// turns CRLF into LF, and the value must stay byte for byte. The key
// defaults to the file name.
async function loadFile(r, file) {
  if (file.size > MAX_FILE) {
    showError(`${file.name} is larger than 1 MiB, the most Kubernetes stores in a Secret.`);
    return;
  }
  showError("");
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

function showError(msg) {
  errorBox.textContent = msg;
  errorBox.hidden = !msg;
}

async function run() {
  const mine = ++seq;
  const req = {
    name: nameInput.value,
    namespace: namespace.value || undefined,
    type: type.value,
    data: rows.map((r) => (r.binary ? { key: r.key.value, value: r.binary, binary: true } : { key: r.key.value, value: r.value.value })),
    sealCert: cert.value.trim() ? cert.value : undefined,
    scope: cert.value.trim() ? scope.value : undefined,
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
    if (mine !== seq) return;
    results.classList.remove("stale");
    // The API always answers JSON; anything else is the server refusing the
    // request (e.g. guard.go's plain-text 403), so show its own words.
    if (!isJSON) {
      showError(`Server answered HTTP ${res.status}` + (body ? ": " + body : ""));
      results.replaceChildren();
      return;
    }
    render(body, req.name.trim());
  } catch (err) {
    if (mine !== seq) return;
    results.classList.remove("stale");
    showError("Could not reach the local dvool process: " + err.message);
    results.replaceChildren();
  }
}

function render(data, name) {
  results.replaceChildren();
  showError(data.error || "");
  if (data.checks?.length) results.append(checksSection(data.checks));
  if (data.sealed) results.append(manifest("lock", "SealedSecret", "safe to commit: only the controller can unseal it", data.sealed, `sealed-${name}.yml`));
  if (data.secret) results.append(manifest("key", "Secret", "holds the values, base64-encoded, not encrypted", data.secret, `${name}.yml`));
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
function manifest(iconName, title, note, yaml, file) {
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
      if (err.name !== "AbortError") showError("Save: " + err.message); // AbortError: the dialog was cancelled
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

addRow();
