"use strict";

// sslxplorer page: sends the target to POST /api/sslxplorer/probe and shows
// the connection, the checks and the chain (rendered by /certview.js).

// Tabs (/tabs.js): each tab has its own form, results and probe counter, so
// a reply always lands in the tab that asked for it; a reply names the tab
// after its target. Tabs live in memory only.
const T = makeTabs({
  bar: document.getElementById("tabs"),
  addButton: document.getElementById("tab-add"),
  panels: document.getElementById("panels"),
  template: document.getElementById("tab-template"),
  setup(tab, q) {
    ["target", "sni", "dns", "ca", "starttls", "versions", "state", "results"].forEach((k) => (tab[k] = q(k)));
    tab.extraCA = q("extra-ca");
    tab.errorBox = q("error-box");
    wire(tab, q);
  },
});

// wire connects one tab's form. Probes are numbered (tab.seq); only the
// reply to the latest one is shown, and Clear drops a pending one.
function wire(tab, q) {
  tab.panel.querySelector("form").addEventListener("submit", (e) => {
    e.preventDefault();
    probe(tab);
  });
  q("clear").addEventListener("click", () => {
    tab.seq++;
    tab.target.value = "";
    tab.sni.value = "";
    tab.dns.value = "";
    tab.ca.value = "";
    tab.starttls.value = "auto";
    tab.versions.checked = false;
    tab.extraCA.open = false;
    busy(tab, false);
    showError(tab, "");
    showState(tab, "");
    tab.results.replaceChildren();
    T.resetName(tab);
    tab.target.focus();
  });
}

function busy(tab, on) {
  tab.results.classList.toggle("stale", on);
}

function showError(tab, msg) {
  tab.errorBox.textContent = msg;
  tab.errorBox.hidden = !msg;
}

function showState(tab, text) {
  tab.state.textContent = text;
  tab.state.hidden = !text;
}

async function probe(tab) {
  const mine = ++tab.seq;
  const { target, sni, dns, ca, starttls, versions } = tab;
  if (!target.value.trim()) {
    showError(tab, "Nothing to connect to — type a host, host:port or URL first.");
    tab.results.replaceChildren();
    return;
  }
  showError(tab, "");
  showState(tab, "Connecting…");
  busy(tab, true);
  try {
    const res = await fetch("/api/sslxplorer/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: target.value, sni: sni.value || undefined, dns: dns.value || undefined, ca: ca.value.trim() ? ca.value : undefined, starttls: starttls.value === "auto" ? undefined : starttls.value, versions: versions.checked || undefined }),
    });
    const isJSON = (res.headers.get("Content-Type") || "").startsWith("application/json");
    const body = isJSON ? JSON.parse(await res.text(), visibleText) : (await res.text()).trim();
    if (mine !== tab.seq) return;
    busy(tab, false);
    showState(tab, "");
    // The API always answers JSON; anything else is the server refusing the
    // request (e.g. guard.go's plain-text 403), so show its own words.
    if (!isJSON) {
      showError(tab, `Server answered HTTP ${res.status}` + (body ? ": " + body : ""));
      tab.results.replaceChildren();
      return;
    }
    render(tab, body);
    T.autoName(tab, (body.target || "").slice(0, 100));
  } catch (err) {
    if (mine !== tab.seq) return;
    busy(tab, false);
    showState(tab, "");
    showError(tab, "Could not reach the local dvool process: " + err.message);
    tab.results.replaceChildren();
  }
}

function render(tab, data) {
  const results = tab.results;
  results.replaceChildren();
  showError(tab, data.error || "");
  if (data.address) results.append(connectionSection(data));
  const certs = data.certs || [];
  if (!certs.length) return;
  const summary = summarySection(certs, "as the server sent them");
  summary.querySelector("h2").append(openButton(data.target, certs));
  results.append(summary);
  certs.forEach((c) => results.append(certCard(c)));
}

// openButton links to cerxplorer in a new browser tab, with the chain
// (certificates only, all public) in the URL fragment, which the browser
// never sends to the server; cerxplorer decodes it and clears it.
function openButton(target, certs) {
  const pem = certs.map((c) => c.pem).join("");
  const href = "/cerxplorer/#" + new URLSearchParams({ name: target, pem });
  const a = el("a", { class: "open-cerx", href, target: "_blank", rel: "noopener" }, "Open in cerxplorer");
  a.prepend(icon("external", 13));
  return a;
}

// connectionSection lists where it connected, the TLS parameters and the
// checks, one row each.
function connectionSection(d) {
  const section = el("section", { class: "connection" });
  section.append(heading("globe-lock", "Connection"));

  const rows = [
    ["Target", d.target, true],
    ...(d.resolved ? [["Resolved via " + (d.dns || "system resolver"), d.resolved.join(", "), true]] : []),
    ["Address", d.address, true],
    ["Server name (SNI)", d.sni || "none (IP address)", !!d.sni],
    ...(d.starttls ? [["STARTTLS", d.starttls, false]] : []),
    ...(d.extraCAs ? [["Extra CAs", d.extraCAs.join(", "), false]] : []),
  ];
  if (d.protocol) {
    rows.push(
      ["Cipher suite", d.cipher || "unknown", !!d.cipher],
      ["ALPN", d.alpn || "none", !!d.alpn],
      ["OCSP stapling", d.ocspStapled ? "stapled" : "not stapled", false],
      ["Handshake", d.handshakeMs + " ms", false],
    );
  }
  if (d.versions) {
    const mark = (v) => (v.error ? "?" : v.accepted ? "yes" : "no");
    rows.push(["TLS versions", d.versions.map((v) => `${v.version} ${mark(v)}`).join(", "), false]);
  }

  const tbody = el("tbody");
  rows.forEach(([label, value, mono]) => {
    const tr = el("tr");
    tr.append(el("th", {}, label), el("td", { class: mono ? "mono" : "" }, value));
    tbody.append(tr);
  });
  (d.checks || []).forEach((c) => {
    const tr = el("tr");
    const td = el("td");
    // "info" (an optional client certificate) is neutral: a plain badge.
    td.append(c.status === "info" ? badge("plain", c.result, "key") : badge(c.status, c.result));
    tr.append(el("th", {}, c.name), td);
    tbody.append(tr);
  });
  if (d.clientCAs?.length) {
    const tr = el("tr");
    const td = el("td", { class: "mono" });
    d.clientCAs.forEach((ca) => td.append(el("span", { class: "line" }, ca)));
    tr.append(el("th", {}, "Client certificate CAs accepted"), td);
    tbody.append(tr);
  }

  const table = el("table", { class: "detail" });
  table.append(tbody);
  const wrap = el("div", { class: "table-wrap" });
  wrap.append(table);
  section.append(wrap);
  return section;
}

const first = T.newTab();
T.select(first);
first.target.focus();
