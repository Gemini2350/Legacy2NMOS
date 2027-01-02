"use strict";

const $ = (id) => document.getElementById(id);

let running = true;

// ---------------------------------------------------------------- tabs

function selectTab(name) {
  document.querySelectorAll("#tabs .tab").forEach((b) =>
    b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".pane").forEach((p) =>
    (p.hidden = p.id !== "pane-" + name));
}

document.querySelectorAll("#tabs .tab").forEach((btn) => {
  btn.onclick = () => selectTab(btn.dataset.tab);
});

// Hide a feature's tab when it is turned off in settings; if the active tab
// just got hidden, fall back to the first visible one.
function applyFeatureTabs(vis) {
  let activeHidden = false;
  document.querySelectorAll("#tabs .tab").forEach((b) => {
    const on = vis[b.dataset.tab] !== false;
    b.hidden = !on;
    if (!on && b.classList.contains("active")) activeHidden = true;
  });
  if (activeHidden) {
    const first = [...document.querySelectorAll("#tabs .tab")].find((b) => !b.hidden);
    if (first) selectTab(first.dataset.tab);
  }
}

// ---------------------------------------------------------------- polling

let lastDevices = [];         // the Dante devices of the last /api/state
let inlineEditing = false;   // a name is being renamed in place (editInPlace)

async function refresh() {
  let state;
  try {
    state = await (await fetch("/api/state")).json();
  } catch {
    setChip($("registry-chip"), "err", "backend offline");
    return;
  }
  if (inlineEditing) return;      // a name is being typed: the lists stay as they are

  running = state.running;
  lastDevices = (state.dante && state.dante.devices) || [];
  $("btn-toggle").textContent = running ? "Stop" : "Start";
  if (state.version) {
    $("settings-version").textContent = "Legacy2NMOS v" + state.version;
    $("app-version").textContent = "v" + state.version;
  }
  applyFeatureTabs({
    sap: state.sap_enabled !== false,
    dante: state.dante_enabled !== false,
    lawo: state.lawo_enabled !== false,
    cymatic: state.cymatic_enabled !== false,
  });
  const host = location.hostname || "<this host>";
  if ($("dns-host")) $("dns-host").textContent = host;
  if ($("dns-domain")) {
    const dom = (state.search_domains || [])[0];
    $("dns-domain").textContent = dom || "<your search domain>";
  }

  const chip = $("registry-chip");
  chip.title = [state.registrar, state.registrar_domain
    ? "found by DNS-SD in " + state.registrar_domain : ""].filter(Boolean).join(" · ");
  const auto = state.registrar_source === "discovered" ? " (auto)" : "";
  const where = registryHost(state.registrar);
  if (!state.registrar) {
    setChip(chip, "warn", state.auto_registrar
      ? "discovering registry…" : "no registry configured");
  } else if (state.registry_ok) {
    setChip(chip, "ok", "registry " + where + auto);
  } else {
    setChip(chip, "err",
      "registry " + where + auto + " — " + (state.registry_error || "unreachable"));
  }
  renderSearchDomain(state);

  const dante = state.dante || { receivers: [], devices: [] };

  $("devices-updated").textContent = dante.devices_updated
    ? "last scan: " + ago(dante.devices_updated) : "";

  $("count-sap").textContent = state.streams.length || "";
  $("count-dante").textContent = (dante.devices || []).length || "";

  window._lastStreams = state.streams;
  renderSap(state.streams);
  renderDante(dante);
  renderLawo(state.lawo || { devices: [] }, state.streams || []);
  renderCymatic(state.cymatic || { devices: [] });
  $("log").textContent = state.log.slice().reverse().join("\n");
}

// "registrar1.office.int:8010" out of the Registration API URL
function registryHost(url) {
  try { return new URL(url).host; } catch { return url || ""; }
}

// The DNS search domain the registry is looked up in — and was found in:
// said in Settings, next to the field that sets it.
function renderSearchDomain(state) {
  const domains = state.search_domains || [];
  const found = state.registrar_domain || "";
  const manual = state.registrar_source === "manual";
  const from = state.search_domain_source === "settings"
    ? "set in Settings" : "the DNS search domains of this host";
  const line = $("search-domains");
  if (line) {
    line.textContent = domains.length
      ? `Searched now: ${domains.join(", ")} (${from})` +
        (found ? ` — registry found in ${found}` : "") +
        (manual ? " — not used while a registry URL is set by hand" : "")
      : "This host has no DNS search domain — enter a domain to search in.";
  }
}

function setChip(el, cls, text) {
  el.className = "chip " + cls;
  el.textContent = text;
}

// ---------------------------------------------------------------- SAP Discovery tab

let lastSapSig = "";

function renderSap(streams) {
  $("empty-sap").hidden = streams.length > 0;
  const sig = JSON.stringify(streams.map((s) => [s.hash, s.name, s.mcast, s.port,
    s.format, s.src_ip, s.origin, s.registered, s.external, s.stale, s.signal,
    s.tx_channels]));
  const body = $("sap-rows");
  if (sig !== lastSapSig) {
    lastSapSig = sig;
    body.innerHTML = streams.map((s) => senderRow(s, true)).join("");
  }
  body.querySelectorAll("td[data-ts]").forEach((td) => {
    td.textContent = ago(parseFloat(td.dataset.ts));
  });
}

// ---------------------------------------------------------------- Dante tab (device-centric)

let lastDanteSig = "";
let openMenu = "";        // ip of the device whose "more" menu is open

// One menu at a time; any click closes it, a click on its button toggles it.
document.addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-menu]");
  const next = btn && btn.dataset.menu !== openMenu ? btn.dataset.menu : "";
  if (next === openMenu) return;
  openMenu = next;
  document.querySelectorAll("button[data-menu]").forEach((b) => {
    const open = b.dataset.menu === openMenu;
    b.setAttribute("aria-expanded", open);
    b.nextElementSibling.hidden = !open;
  });
});

function renderDante(dante) {
  const devices = dante.devices || [];
  const receivers = dante.receivers || [];
  window._lastDevices = devices;
  window._lastDante = dante;
  $("empty-dante").hidden = devices.length > 0 || receivers.length > 0
    || (dante.unanswered || []).length > 0;

  const sig = JSON.stringify([devices, receivers, dante.unanswered || [], dante.device_names || {},
    (window._lastStreams || []).map((s) => [s.hash, s.name, s.mcast, s.src_ip,
      s.registered, s.external, s.stale, s.signal, s.tx_channels])]);
  if (sig === lastDanteSig) {
    $("device-list").querySelectorAll("td[data-ts]").forEach((td) => {
      td.textContent = ago(parseFloat(td.dataset.ts));
    });
    return;
  }
  lastDanteSig = sig;

  const streams = window._lastStreams || [];
  const sendersByIp = {};
  for (const s of streams) (sendersByIp[s.src_ip] ||= []).push(s);
  // a virtual device is a receiver made of receivers on real devices
  const isVirtual = (r) => (r.members || []).length > 0 || !r.dante_device_ip;
  const byId = Object.fromEntries(receivers.map((r) => [r.nmos_id, r]));
  const nameOf = Object.fromEntries(devices.map((d) => [d.ip, d.name]));
  const virtuals = receivers.filter(isVirtual);
  const groupOf = {};
  for (const v of virtuals) for (const id of v.members || []) groupOf[id] = v.label;
  const rxByIp = {};
  for (const r of receivers) {
    if (isVirtual(r)) continue;
    r.group = groupOf[r.nmos_id] || "";
    r.device_name = nameOf[r.dante_device_ip] || (dante.device_names || {})[r.dante_device_ip]
      || r.dante_device_ip;
    (rxByIp[r.dante_device_ip] ||= []).push(r);
  }
  window._lastReceivers = receivers;

  // Devices that reach us over DNS discovery but cannot be controlled.
  $("dante-notices").innerHTML = (dante.unanswered || []).map((u) =>
    `<div class="notice"><span class="mono">${esc(u.ip)}</span> announces itself but ` +
    (u.reason === "refused"
      ? "refuses control: its UDP port 4440 is closed. A device enrolled in a " +
        "Dante Domain does that — remove it from the domain to use it here."
      : "does not answer on UDP 4440. Check routing and firewall from this " +
        "host to the device — for a virtual soundcard also the firewall of " +
        "the computer it runs on.") + "</div>").join("");

  const dl = $("device-ips");
  dl.innerHTML = "";
  for (const d of devices) {
    if (!d.aes67_enabled) continue;       // receivers need AES67 mode
    const o = document.createElement("option");
    o.value = d.ip; o.label = d.name; dl.appendChild(o);
  }

  // every device as one entry of the list: the ones that answer, then the
  // ones that do not right now (switched off, moved) — those with receivers
  // or senders here and those added by hand. They stay visible and removable.
  const lastName = dante.device_names || {};
  const silent = (d) => d.manual && d.reachable === false;
  const known = new Set(devices.map((d) => d.ip));
  const entries = [
    ...virtuals.map((v) => virtualEntry(v, (v.members || []).map((id) => byId[id]).filter(Boolean))),
    ...devices.filter((d) => !silent(d)).map((d) => deviceEntry(d, sendersByIp[d.ip], rxByIp[d.ip])),
    ...devices.filter(silent).map((d) => offlineEntry(d.ip, rxByIp[d.ip], true, lastName[d.ip])),
    // ... and those known for their senders that do not answer
    ...[...new Set([...Object.keys(rxByIp), ...(dante.offline || [])])]
      .filter((ip) => !known.has(ip))
      .map((ip) => offlineEntry(ip, rxByIp[ip], false, lastName[ip])),
  ];
  renderDeviceList(entries);
}

// ---------------------------------------------------------------- device list

// How the list is shown: search text, quick filters, sort order and which
// devices are open. Kept in the browser, so a reload shows the same list.
const view = (() => {
  let saved = {};
  try { saved = JSON.parse(localStorage.getItem("deviceList") || "{}"); } catch { /* fresh */ }
  return { query: "", filters: new Set(), sort: saved.sort || "", desc: !!saved.desc,
           open: new Set(saved.open || []) };
})();

function saveView() {
  try {
    localStorage.setItem("deviceList", JSON.stringify(
      { sort: view.sort, desc: view.desc, open: [...view.open] }));
  } catch { /* private mode: the list just starts fresh next time */ }
}

function redrawDevices() {
  lastDanteSig = "";
  if (window._lastDante) renderDante(window._lastDante);
}

const FILTERS = [
  ["offline", "Offline", "Devices that do not answer"],
  ["ptp", "PTP not locked", "Devices whose clock is not locked"],
  ["noaudio", "No audio", "Devices with a connected receiver that gets no audio"],
];

const COLUMNS = [
  ["name", "Device"], ["ip", "Address"], ["type", "Type"], ["", "AES67"], ["", "PTP"],
  ["tx", "TX"], ["rx", "RX"], ["", "Latency"], ["", ""],
];

function ipKey(ip) {
  return ip.split(".").map((o) => o.padStart(3, "0")).join(".");
}

// ---- descriptions and tags (IS-13): shown as chips, edited in one dialog

const notesIndex = {};      // "kind/id" -> what the editor shows for it

function tagLines(tags) {
  return Object.entries(tags || {}).map(([k, v]) => (v.length ? `${k}: ${v.join(", ")}` : k));
}

// own tags, then the ones inherited from the device; a click searches for it
function tagChips(x) {
  const chip = (cls, from) => ([k, v]) => {
    const text = v.length ? `${k}: ${v.join(", ")}` : k;
    return `<button class="tagchip${cls}" data-tagfind="${esc(text)}"
      title="${esc(text)}${from} — click to show everything with this tag">${esc(text)}</button>`;
  };
  const html = Object.entries(x.tags || {}).map(chip("", "")).join("")
    + Object.entries(x.device_tags || {}).map(chip(" inherited", " (from the device)")).join("");
  return html ? `<span class="tags">${html}</span>` : "";
}

// the button that opens the editor; nothing for what is not an NMOS resource
function notesButton(kind, id, x, label) {
  if (!id) return "";
  notesIndex[`${kind}/${id}`] = { label, description: x.description || "",
    tags: x.tags || {}, device_tags: x.device_tags || {} };
  const has = x.description || Object.keys(x.tags || {}).length;
  return `<button class="tagbtn${has ? " has" : ""}" data-notes="${kind}/${id}"
    title="${esc(x.description || "Set a description and tags (NMOS IS-13)")}"
    aria-label="Description and tags of ${esc(label)}">${has ? "Tags" : "+ Tag"}</button>`;
}

function tagSearchText(x) {
  return [...tagLines(x.tags), ...tagLines(x.device_tags), x.description || ""].join(" ");
}

// What the list needs to know about a device that answers.
function deviceEntry(d, senders = [], receivers = []) {
  const noAudio = receivers.filter((r) => r.active && ["no_audio", "no_channel"].includes(r.stream_health)).length;
  const ptpBad = d.aes67_enabled && !["locked", "leader"].includes(d.clock_sync);
  // The dot says only whether the device is there and its clock is locked.
  // What is wrong with a receiver or a sender is shown on its own line.
  const level = d.clock_sync === "unlocked" ? "err"
    : ["locked", "leader"].includes(d.clock_sync) ? "ok" : "warn";
  return {
    ip: d.ip, name: d.name || "", d, senders, receivers, offline: false,
    type: deviceType(d), ptpBad, noAudio, level,
    text: [d.name, d.ip, d.mac, deviceType(d), d.model, d.clock_gm, tagSearchText(d)]
      .join(" ").toLowerCase(),
    inner: [...senders.map((s) => [s.name, s.mcast, tagSearchText(s)].join(" ")),
            ...receivers.map((r) => [r.label, r.sender_name, r.sender_device, r.source,
                                     tagSearchText(r)].join(" "))]
      .join(" ").toLowerCase(),
  };
}

// name = what the device called itself when it last answered ("" = never seen)
function offlineEntry(ip, receivers = [], manual, name) {
  return {
    ip, name: name || "", d: null, senders: [], receivers, offline: true, manual,
    type: "", ptpBad: false, noAudio: 0, level: "off",
    text: [name, ip].join(" ").toLowerCase(),
    inner: receivers.map((r) => [r.label, r.sender_name].join(" ")).join(" ").toLowerCase(),
  };
}

// A virtual device: one receiver made of receivers on several real devices.
function virtualEntry(v, members) {
  const bad = members.filter((m) => v.active && (!m.active || ["no_audio", "no_channel"].includes(m.stream_health))).length;
  const devices = new Set(members.map((m) => m.dante_device_ip)).size;
  return {
    ip: "virtual:" + v.nmos_id, name: v.label, v, members, virtual: true, offline: false,
    d: null, senders: [], receivers: members, ptpBad: false, noAudio: bad,
    type: `${members.length} receiver${members.length === 1 ? "" : "s"} on ${devices} device${devices === 1 ? "" : "s"}`,
    level: v.active ? "ok" : "idle",
    text: [v.label, "virtual", tagSearchText(v)].join(" ").toLowerCase(),
    inner: members.map((m) => [m.label, m.device_name, m.dante_device_ip].join(" "))
      .concat([v.sender_name, v.sender_device, v.source]).join(" ").toLowerCase(),
  };
}

function virtualRow(e, open) {
  const { v, members } = e;
  const row = document.createElement("div");
  row.className = "dev virtual" + (open ? " open" : "");
  const dotTip = { ok: "connected", idle: "not connected" }[e.level];
  row.innerHTML = `
    <div class="dev-line" role="row">
      <span class="c0">${expander(e.ip, open, v.label)}<span class="dot ${e.level}" title="${dotTip}"></span>
        <span class="dev-name" title="${esc(v.label)}">${esc(v.label)}</span>
        <button class="pencil" data-rxrename="${v.nmos_id}" data-rnval="${esc(v.label)}"
          title="Rename this virtual device" aria-label="Rename this virtual device"></button>
        ${notesButton("receivers", v.nmos_id, v, v.label)}</span>
      <span class="c1">${badge("virtual", "virtual")}</span>
      <span class="c2 dim">${esc(e.type)}<span class="sub">takes a ${v.channels}-channel stream${tagChips(v)}</span></span>
      <span class="c3 wide">${v.active ? badge("reg", "active") : badge("pending", "idle")}
        ${v.sender_name ? `<span class="note" title="${esc(v.source || "")}">← ${esc(v.sender_name)}</span>` : ""}</span>
      <span class="c5"></span>
      <span class="c6 num${e.noAudio ? " bad" : ""}" title="${
        e.noAudio ? `${e.noAudio} of its receivers without audio` : ""}">${
        members.length ? members.length : ""}</span>
      <span class="c7"></span>
      <span class="c8 dev-actions">
        <button class="icon" data-rxdel="${v.nmos_id}"
          title="Remove this virtual device; its receivers stay">Remove</button>
      </span>
    </div>
    <div class="device-body" ${open ? "" : "hidden"}>
      <div class="lane">
        <div class="lane-title rx">Connection</div>
        ${laneTable("rx", [receiverRow(v)])}
      </div>
      <div class="lane${members.length ? "" : " empty"}">
        <div class="lane-title rx">Made of <span class="count">${members.length}</span></div>
        ${members.length
          ? laneTable("rx", members.map((m) => receiverRow(m, true))) : ""}
      </div>
    </div>`;
  return row;
}

function renderDeviceList(entries) {
  const counts = { offline: entries.filter((e) => e.offline).length,
                   ptp: entries.filter((e) => e.ptpBad).length,
                   noaudio: entries.filter((e) => e.noAudio).length };
  $("device-filters").innerHTML = FILTERS.map(([key, label, tip]) =>
    `<button class="filter${view.filters.has(key) ? " on" : ""}${counts[key] ? " hit" : ""}"
       data-filter="${key}" aria-pressed="${view.filters.has(key)}" title="${tip}"
       ${counts[key] || view.filters.has(key) ? "" : "disabled"}>${label}
       <span class="count">${counts[key]}</span></button>`).join("");

  const words = view.query.toLowerCase().split(/\s+/).filter(Boolean);
  const hit = (e, text) => words.every((w) => text.includes(w));
  let shown = entries.filter((e) =>
    hit(e, e.text + " " + e.inner)
    && (!view.filters.size
      || (view.filters.has("offline") && e.offline)
      || (view.filters.has("ptp") && e.ptpBad)
      || (view.filters.has("noaudio") && e.noAudio)));
  if (view.sort) {
    const key = { name: (e) => e.name.toLowerCase(), ip: (e) => ipKey(e.ip),
                  type: (e) => e.type.toLowerCase(), tx: (e) => e.senders.length,
                  rx: (e) => e.receivers.length }[view.sort];
    shown = shown.slice().sort((x, y) => {
      const a = key(x), b = key(y);
      return (a < b ? -1 : a > b ? 1 : 0) * (view.desc ? -1 : 1);
    });
  }

  const list = $("device-list");
  list.hidden = entries.length === 0;
  $("device-tools").hidden = entries.length === 0;
  const allOpen = shown.length > 0 && shown.every((e) => view.open.has(e.ip));
  $("btn-expand-all").textContent = allOpen ? "Collapse all" : "Expand all";
  $("btn-expand-all").dataset.open = allOpen ? "1" : "";
  window._shownDevices = shown.map((e) => e.ip);
  $("device-count").textContent = shown.length === entries.length
    ? `${entries.length} device${entries.length === 1 ? "" : "s"}`
    : `${shown.length} of ${entries.length} devices`;

  const head = `<div class="dev-line dev-cols" role="row">` + COLUMNS.map(([key, label], i) => {
    if (!key) return `<span class="c${i}" role="columnheader">${label}</span>`;
    const on = view.sort === key;
    return `<span class="c${i}" role="columnheader"
        aria-sort="${on ? (view.desc ? "descending" : "ascending") : "none"}">
      <button class="sort${on ? " on" : ""}" data-sort="${key}"
        title="Sort by ${label.toLowerCase()}">${label}<span class="arrow">${
          on ? (view.desc ? "▼" : "▲") : ""}</span></button></span>`;
  }).join("") + `</div>`;

  list.innerHTML = head + (shown.length ? "" :
    `<div class="dev-none">No device matches${view.query ? ` “${esc(view.query)}”` : ""}.
       <button class="icon" data-clearview="1">Show all</button></div>`);
  for (const e of shown) {
    // a search that only hits a sender or receiver opens the device it is on
    const open = view.open.has(e.ip) || (words.length > 0 && !hit(e, e.text));
    list.appendChild(e.virtual ? virtualRow(e, open)
      : e.offline ? offlineRow(e, open) : deviceRow(e, open));
  }
}

function expander(ip, open, name) {
  return `<button class="expand" data-expand="${esc(ip)}" aria-expanded="${open}"
    title="${open ? "Hide" : "Show"} senders and receivers"
    aria-label="${open ? "Hide" : "Show"} senders and receivers of ${esc(name || ip)}"></button>`;
}

function offlineRow(e, open) {
  const { ip, receivers, manual, name } = e;
  const row = document.createElement("div");
  row.className = "dev offline" + (open ? " open" : "");
  row.innerHTML = `
    <div class="dev-line" role="row">
      <span class="c0">${expander(ip, open, name)}<span class="dot off" title="offline"></span>
        <span class="dev-name"${name ? ` title="Name the device had when it last answered"` : ""}>${
          esc(name) || "Device not found"}</span>
        ${manual ? badge("manual", "manual") : ""}</span>
      <span class="c1 mono">${esc(ip)}</span>
      <span class="c2"></span>
      <span class="c3 wide">${badge("stale", "offline")}
        <span class="note">not answering${receivers.length
          ? " — its receivers are out of the NMOS registry until it is back" : ""}</span></span>
      <span class="c5"></span>
      <span class="c6 num">${receivers.length ? receivers.length : ""}</span>
      <span class="c7"></span>
      <span class="c8 dev-actions">
        <button class="icon" data-devforget="${esc(ip)}" data-rxcount="${receivers.length}"
          data-manual="${manual ? "1" : ""}" data-devname="${esc(name || "")}"
          title="Remove this device and its receivers from the gateway">Remove device</button>
      </span>
    </div>
    <div class="device-body" ${open ? "" : "hidden"}>
      ${receivers.length ? `<div class="lane">
        <div class="lane-title rx">Receivers <span class="count">${receivers.length}</span>
          <span class="lane-hint">senders are unknown while the device is offline</span></div>
        ${laneTable("rx", receivers.map((r) => receiverRow(r)))}
      </div>` : `<div class="lane-empty">Not answering — its senders and receivers are unknown.</div>`}
    </div>`;
  return row;
}

// microseconds as milliseconds without trailing zeros (2, 2.5, 10.979)
function fmtMs(us) {
  return String(Math.round(us) / 1000);
}

function deviceRow(e, open) {
  const { d, senders, receivers } = e;
  const row = document.createElement("div");
  row.className = "dev" + (open ? " open" : "");
  const rate = d.sample_rate ? (d.sample_rate / 1000) + " kHz" : "";
  const latency = d.aes67_enabled && d.aes67_latency_us
    ? `<span class="mono" title="AES67 receive latency of this device. Changing it connects the running receivers of the device again.">${fmtMs(d.aes67_latency_us)} ms</span>
       <button class="pencil" data-latency="${esc(d.ip)}" data-devname="${esc(d.name)}"
         data-latval="${d.aes67_latency_us}" data-latmin="${d.aes67_latency_min_us || 0}"
         data-latmax="${d.aes67_latency_max_us || 0}"
         title="Set AES67 receive latency" aria-label="Set AES67 receive latency"></button>`
    : "";

  // the lane's "+" sits in its title line; an empty lane is that line alone
  const lane = (kind, label, rows, add) => `
      <div class="lane${rows.length ? "" : " empty"}">
        <div class="lane-title ${kind}">${label} <span class="count">${rows.length}</span>
          ${d.aes67_enabled ? add : `<span class="lane-hint">needs AES67 mode</span>`}</div>
        ${rows.length ? laneTable(kind, rows) : ""}
      </div>`;
  // without AES67 mode there is nothing to list: one line says so
  const body = !d.aes67_enabled && !senders.length && !receivers.length
    ? `<div class="lane-empty">Senders and receivers need AES67 mode${
        d.aes67_supported === false ? ", which this device does not support. It is only listed." : " — switch it on with Enable AES67."}</div>`
    : null;

  // PTPv1 can be switched off while PTPv2 is on — then PTPv2 still carries the
  // clock. That does not depend on the AES67 mode: a Q-SYS Core locks to PTPv2
  // without it. Switching PTPv1 on again is always offered.
  const ptpv2On = !!d.clock_ptpv2 && d.clock_ptpv2 !== "off";
  const menuItems = [
    d.reachable ? `<button data-identify="${esc(d.ip)}" data-devname="${esc(d.name)}"
          title="Flash this device's ID LED for a few seconds (Dante Controller's Identify)">Identify</button>` : "",
    d.avio_level && d.reachable ? `<button data-aviolevel="${esc(d.ip)}"
          title="Analog level of this AVIO adapter">Analog level…</button>` : "",
    d.preamp ? `<button data-preamp="${esc(d.ip)}"
          title="Gain, MIC/LINE, 80 Hz high-pass and +48 V of this device's inputs">Preamp…</button>` : "",
    d.reachable && ptpv2On && d.clock_ptpv1 !== "off"
      ? `<button data-ptpv1off="${esc(d.ip)}" data-devname="${esc(d.name)}"
          title="Disable PTPv1 (the Dante-native clock) on this device — offered while PTPv2 is on, which then carries the clock. Stops its Dante-native clock.">Disable PTPv1</button>` : "",
    d.reachable && d.clock_ptpv1 === "off"
      ? `<button data-ptpv1on="${esc(d.ip)}"
          title="Switch PTPv1 (the Dante-native clock) on again on this device">Enable PTPv1</button>` : "",
    !d.aes67_reboot ? `<button data-reboot="${esc(d.ip)}" data-devname="${esc(d.name)}"
          title="Reboot this device">Reboot device</button>` : "",
    d.manual ? `<button data-devdel="${esc(d.ip)}"
          title="Remove this manually added device">Remove device</button>` : "",
  ].filter(Boolean);

  const dotTip = { ok: "reachable, clock locked", warn: "clock not locked yet", err: "clock unlocked" }[e.level];
  const rxTip = e.noAudio ? `${e.noAudio} connected receiver${e.noAudio === 1 ? "" : "s"} without audio` : "";
  // a device that reports no AES67 mode (Dante Virtual Soundcard, for one) is
  // only listed: the gateway cannot make senders or receivers on it
  const noAes67 = !d.aes67_enabled && d.aes67_supported === false;
  row.innerHTML = `
    <div class="dev-line${noAes67 ? " no-aes67" : ""}" role="row">
      <span class="c0">${expander(d.ip, open, d.name)}<span class="dot ${e.level}" title="${dotTip}"></span>
        <span class="dev-name" title="${esc(d.name)}">${esc(d.name) || "&lt;unnamed&gt;"}</span>
        <button class="pencil" data-devrename="${esc(d.ip)}" data-devname="${esc(d.name)}"
          title="Rename this Dante device" aria-label="Rename this Dante device"></button>
        ${notesButton("devices", d.nmos_id, d, d.name)}
        ${d.manual ? badge("manual", "manual") : ""}</span>
      <span class="c1 mono" title="${esc(d.mac ? "MAC " + d.mac : "MAC not reported yet")}">${esc(d.ip)}</span>
      <span class="c2 dim" title="${esc([d.model ? "Dante model " + d.model : "", rate,
        `${d.tx_channels} TX / ${d.rx_channels} RX channels`].filter(Boolean).join(" · "))}">${
        esc(e.type)}<span class="sub">${rate}${tagChips(d)}</span></span>
      <span class="c3">${d.aes67_enabled ? badge("reg", "AES67")
          : d.aes67_supported === true ? badge("pending", "AES67 off")
          : d.aes67_supported === false ? `<span title="This device reports no AES67 mode. Legacy2NMOS cannot create senders or receivers on it; it is only listed.">${badge("idle", "AES67 not supported")}</span>`
          : `<span title="AES67 is off or not available. Whether this device supports it cannot be checked across subnets.">${badge("idle", "AES67 ?")}</span>`}
        ${d.aes67_reboot ? badge("pending", "reboot required") : ""}</span>
      <span class="c4" title="${esc(clockInfo(d))}">${clockBadges(d)}</span>
      <span class="c5 num">${senders.length ? senders.length : ""}</span>
      <span class="c6 num${e.noAudio ? " bad" : ""}" title="${rxTip}">${
        receivers.length ? receivers.length : ""}</span>
      <span class="c7">${latency}</span>
      <span class="c8 dev-actions">
        ${!d.aes67_enabled && d.aes67_supported !== false ? `<button class="icon" data-aes67on="${esc(d.ip)}"
          data-devname="${esc(d.name)}" data-aes67unknown="${d.aes67_supported === true ? "" : "1"}"
          title="Enable AES67 mode on this device (needs a reboot)">Enable AES67</button>` : ""}
        ${d.aes67_reboot ? `<button class="icon" data-reboot="${esc(d.ip)}"
          data-devname="${esc(d.name)}"
          title="Reboot the device to apply the AES67 mode">Reboot</button>` : ""}
        ${menuItems.length ? `<button class="icon" data-menu="${esc(d.ip)}" aria-haspopup="true"
          aria-expanded="${openMenu === d.ip}" title="More actions" aria-label="More actions">&#8943;</button>
        <div class="menu" ${openMenu === d.ip ? "" : "hidden"}>${menuItems.join("")}</div>` : ""}
      </span>
    </div>
    <div class="device-body" ${open ? "" : "hidden"}>
      ${body || lane("tx", "Senders", senders.map((s) => senderRow(s, false)),
        `<button class="icon add" data-createtx="${esc(d.ip)}" data-txname="${esc(d.name)}"
          title="Create a multicast TX flow (NMOS sender) on this device" aria-label="Create TX flow">+</button>`)}
      ${body ? "" : lane("rx", "Receivers", receivers.map((r) => receiverRow(r)),
        `<button class="icon add" data-mkrx="${esc(d.ip)}" data-mkname="${esc(d.name)}"
          title="Add an NMOS receiver on this device" aria-label="Add receiver">+</button>`)}
    </div>`;
  return row;
}

// Opening a device, sorting, filtering: none of it asks the backend.
$("device-list").addEventListener("click", (e) => {
  const btn = e.target.closest("button");
  let ip = btn && btn.dataset.expand;
  if (btn && btn.dataset.sort) {
    const key = btn.dataset.sort;
    if (view.sort !== key) { view.sort = key; view.desc = false; }
    else if (!view.desc) view.desc = true;
    else { view.sort = ""; view.desc = false; }       // third click: as scanned
  } else if (btn && btn.dataset.clearview) {
    view.query = ""; view.filters.clear(); $("device-search").value = "";
  } else if (!ip) {
    // a click on the line itself (not on one of its buttons) opens it too
    const line = !btn && !e.target.closest(".menu") && e.target.closest(".dev-line:not(.dev-cols)");
    if (!line || String(getSelection())) return;
    ip = line.querySelector("button[data-expand]").dataset.expand;
  }
  if (ip) view.open.has(ip) ? view.open.delete(ip) : view.open.add(ip);
  saveView();
  redrawDevices();
});

$("device-filters").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-filter]");
  if (!btn) return;
  const key = btn.dataset.filter;
  view.filters.has(key) ? view.filters.delete(key) : view.filters.add(key);
  redrawDevices();
});

$("device-search").addEventListener("input", (e) => {
  view.query = e.target.value.trim();
  redrawDevices();
});
$("device-search").addEventListener("keydown", (e) => {
  if (e.key === "Escape" && e.target.value) { e.target.value = ""; view.query = ""; redrawDevices(); }
});

$("btn-expand-all").onclick = () => {
  const shown = window._shownDevices || [];
  if ($("btn-expand-all").dataset.open) shown.forEach((ip) => view.open.delete(ip));
  else shown.forEach((ip) => view.open.add(ip));
  saveView();
  redrawDevices();
};

function senderRow(s, showSrc) {
  let status;
  if (s.stale) status = badge("stale", "stale");
  else if (s.external) status = badge("ext", "in registry (external)");
  else if (s.registered) status = badge("reg", "registered");
  else status = badge("pending", "pending");
  const src = showSrc ? `<td class="mono">${esc(s.src_ip)}</td>` : "";
  // inside a device the state is a dot in front of the name
  const [dotCls, dotTip] = s.stale ? ["err", "stale — the stream is gone"]
    : s.external ? ["idle", "in the registry, registered by someone else"]
    : s.registered ? ["ok", "registered in the registry"] : ["warn", "not registered yet"];
  const dot = showSrc ? "" : `<span class="dot ${dotCls}" role="img" title="${dotTip}" aria-label="${dotTip}"></span>`;
  return `<tr class="tx-row${s.stale ? " stale" : ""}">
    <td class="name" title="${esc(s.name)}"><span class="name-wrap">${dot}
      <span class="name-text">${esc(s.name) || "<i>unnamed</i>"}</span>
      <button class="pencil" data-rename="${s.hash}" data-rnval="${esc(s.name)}"
        title="Set the NMOS name" aria-label="Set the NMOS name"></button>
      ${s.registered && !s.external ? notesButton("senders", s.sender_id, s, s.name) : ""}</span>${
      tagChips(s)}</td>
    <td class="mono c-addr">${esc(s.mcast)}:${s.port ?? ""}</td>
    <td class="c-format">${esc(s.format)}${s.tx_channels ? ` <span class="chmap"
      title="TX channels of the device this stream carries">← TX ${s.tx_channels.join(", ")}</span>
      <button class="pencil" data-txmap="${s.hash}"
        title="Channel map: which TX channel of the device each stream channel carries"
        aria-label="Channel map of ${esc(s.name)}"></button>` : ""}</td>
    ${showSrc ? `<td>${badge(s.origin, { sap: "SAP", manual: "manual",
      dante: "Dante", "dante-tx": "Dante TX" }[s.origin] || s.origin)}</td>` : ""}
    ${src}
    ${showSrc ? `<td class="c-status">${status}${signalIcon(s.signal)}</td>`
      : `<td class="c-level">${signalIcon(s.signal)}${meter(s.src_ip, "tx", s.tx_channels)}</td>`}
    <td class="c-ago" data-ts="${s.last_seen}">${ago(s.last_seen)}</td>
    <td class="row-actions">
      <button class="icon" data-sdp="${s.hash}" title="View SDP">SDP</button>
      <button class="icon" data-del="${s.hash}" title="Remove stream">&#10005;</button>
    </td></tr>`;
}

// The column titles of a lane; they show on a wide window, where senders and
// receivers are laid out in the same columns.
const LANE_COLS = {
  tx: `<tr class="lane-cols"><td class="name"></td><td class="c-addr">Multicast</td>
    <td class="c-format">Format · TX channels</td><td class="c-level">Level</td></tr>`,
  rx: `<tr class="lane-cols"><td class="name"></td><td class="c-chan">Dante channels</td>
    <td class="c-source">Source</td><td class="c-level">Level</td></tr>`,
};
const laneTable = (kind, rows) => `<table><tbody>${LANE_COLS[kind]}${rows.join("")}</tbody></table>`;

// inVirtual: shown as a member of a virtual device — say which device it is on
function receiverRow(r, inVirtual) {
  const virtual = (r.members || []).length > 0 || !r.dante_device_ip;
  const chRange = r.channels > 1
    ? `${r.dante_base_channel}–${r.dante_base_channel + r.channels - 1}`
    : `${r.dante_base_channel}`;
  // which stream channel each Dante channel takes — said only when it is not
  // simply 1, 2, ... in order (always for a member of a virtual device)
  const sources = r.stream_channels || [];
  const mapNote = inVirtual || sources.some((c, i) => c !== i + 1)
    ? `<span class="chmap" title="Stream channel taken by each Dante channel">stream ${
        sources.map((c) => c || "–").join(", ")}</span>` : "";
  // the state is a dot in front of the name: grey while nothing is connected,
  // else what the device says about the audio. Only a fault is also spelled out.
  let dotCls = "idle", dotTip = "idle — nothing is connected", fault = "";
  if (r.active) {
    const codes = (r.rx_status_codes || []).join(","), flows = (r.rx_flow_codes || []).join(",");
    const detail = ` (Dante subscription status ${codes || "?"}, rx status ${flows || "?"})`;
    const fmap = { connected: ["ok", "connected, audio arrives"],
      warning: ["warn", "connected, but the device reports a warning"],
      no_audio: ["err", "connected, but NO AUDIO arrives"],
      no_channel: ["err", "connected, but the stream does not have the channel this receiver takes"] };
    [dotCls, dotTip] = fmap[r.stream_health] || ["ok", "connected"];
    dotTip += detail;
    if (r.stream_health === "no_audio") fault = badge("stale", "NO AUDIO");
    if (r.stream_health === "no_channel") fault = badge("stale", "NO STREAM CHANNEL");
  }
  const dot = `<span class="dot ${dotCls}" role="img" title="${esc(dotTip)}" aria-label="${esc(dotTip)}"></span>`;
  // one line for where the audio comes from: the NMOS sender when it is known
  // (the raw source stays in the tooltip), else what the device reports
  let source = r.source ? `<span class="note" title="${esc(r.source)}">${esc(r.source)}</span>` : "";
  if (r.sender_id) {
    const dest = /->\s*(\S+)/.exec(r.source || "");
    // the device is said only when the sender's name does not start with it
    const named = (r.sender_name || "").toLowerCase();
    const device = r.sender_name && r.sender_device
      && !named.startsWith(r.sender_device.toLowerCase()) ? r.sender_device : "";
    const where = [device, dest ? dest[1] : ""].filter(Boolean);
    source = `<span title="NMOS sender ${esc(r.sender_id)}${r.source ? " · " + esc(r.source) : ""}">${
      esc(r.sender_name || r.sender_id)}${
      where.length ? ` <span class="note">${esc(where.join(" · "))}</span>` : ""}</span>`;
  }
  // the last command only shows when it did not go through
  let lastCmd = "", details = "";
  if (r.last_result && r.last_result.length) {
    if (r.last_ack === false) lastCmd = badge("stale", "NO ACK");
    else if (r.last_ack !== true) lastCmd = badge("sap", "sent");
    details = `<button class="icon" data-rxdetail="${r.nmos_id}"
      title="What was last sent to the device, and its answer">details</button> `;
  }
  return `<tr class="rx-row">
    <td class="name" title="${esc(r.label)}"><span class="name-wrap">${dot}
      <span class="name-text">${esc(r.label)}</span>
      <button class="pencil" data-rxrename="${r.nmos_id}" data-rnval="${esc(r.label)}"
        title="Rename this NMOS receiver" aria-label="Rename this NMOS receiver"></button>
      ${notesButton("receivers", r.nmos_id, r, r.label)}</span>${tagChips(r)}</td>
    <td class="c-chan"><span class="chan-wrap">${virtual
      ? `<span class="chan-text">${r.channels}-channel stream</span>`
      : `<span class="chan-text">${inVirtual ? `<span class="note">${esc(r.device_name || r.dante_device_ip)}</span> ` : ""}ch ${chRange}</span>`}${
      mapNote}${
      !inVirtual && r.group ? `<span class="ingroup" title="This receiver is part of the virtual device ${esc(r.group)}">${esc(r.group)}</span>` : ""}
      <button class="pencil" data-rxmap="${r.nmos_id}"
        title="Channel map: which stream channel each module channel takes"
        aria-label="Channel map of ${esc(r.label)}"></button></span></td>
    <td class="c-level">${fault}${signalIcon(r.signal)}${virtual ? "" : meter(r.dante_device_ip, "rx",
      Array.from({ length: r.channels }, (_, i) => r.dante_base_channel + i))}</td>
    <td class="c-cmd">${lastCmd}</td>
    <td class="c-source">${source}</td>
    <td class="row-actions">
      ${details}${virtual ? "" : `<button class="icon" data-rxdel="${r.nmos_id}" title="Remove receiver">&#10005;</button>`}
    </td></tr>`;
}

function receiverInline(r) {
  return r.active ? badge("reg", "active") : badge("pending", "idle");
}

// ---------------------------------------------------------------- Lawo tab

let lastLawoSig = "";

function renderLawo(lawo, streams) {
  const devices = lawo.devices || [];
  $("empty-lawo").hidden = devices.length > 0;
  const mine = (d) => streams.filter((s) => s.lawo && s.lawo.host === d.host
    && s.lawo.port === d.port);
  const sig = JSON.stringify([devices, devices.map((d) => mine(d).map((s) =>
    [s.hash, s.name, s.mcast, s.port, s.format, s.registered]))]);
  if (sig === lastLawoSig) return;
  lastLawoSig = sig;
  window._lawoDevices = devices;
  const list = $("lawo-list");
  // a tree that is open stays open over a redraw
  const open = {};
  list.querySelectorAll(".lawo-tree").forEach((t) => { if (t.childNodes.length) open[t.id] = t; });
  list.innerHTML = "";
  for (const d of devices) {
    const ident = d.identity || {};
    const name = d.label && d.label !== d.host ? d.label : (ident.role || d.host);
    const senders = mine(d);
    const senderRows = senders.map((s) => {
      const at = (d.senders || []).find((x) => x.sender === s.lawo.sender
        && x.stream === s.lawo.stream) || {};
      return `<div class="lawo-row">
        <span class="dot ${s.registered ? "ok" : "warn"}"
          title="${s.registered ? "Registered as an NMOS sender" : "Not registered yet"}"></span>
        <span class="name-text">${esc(s.name)}</span>
        <span class="mono">${esc(s.mcast)}:${s.port}</span>
        <span>${esc(s.format || "")}</span>
        <span class="mono note">${esc((at.inputs || []).join(", "))}</span>
        <button class="icon" data-lawosdp="${s.hash}" title="Show the SDP read from the device">SDP</button>
        <button class="icon" data-lawosenderdel="${s.hash}" data-lawoname="${esc(s.name)}"
          title="Delete this sender on the device">&#10005;</button>
      </div>`;
    }).join("");
    const receiverRows = (d.receivers || []).map((r) => {
      const health = { connected: ["ok", "Receiving"], no_audio: ["err", r.error || "No packets"] }[
        r.stream_health] || (r.active ? ["warn", "Connected, no status from the device yet"]
        : ["off", "Not connected"]);
      const from = r.active ? (r.sender_name
        ? `${r.sender_name}${r.sender_device ? " · " + r.sender_device : ""}` : r.source) : "";
      return `<div class="lawo-row">
        <span class="dot ${health[0]}" title="${esc(health[1])}"></span>
        <span class="name-text">${esc(r.label)}</span>
        <span class="note" title="${esc(r.source || "")}">${esc(from || "not connected")}</span>
        <span>${r.active ? r.channels + " ch" : ""}</span>
        <span class="mono note">${esc((r.outputs || []).join(", "))}</span>
        <span class="note" title="Link offset (delay): ${r.delay} samples">${r.delay
          ? (r.delay / 48).toFixed(r.delay % 48 ? 1 : 0) + " ms" : ""}</span>
        ${r.nmos_id ? `<button class="icon" data-lawo-rxdel="${r.nmos_id}"
          data-lawoname="${esc(r.label)}" title="Delete this receiver on the device">&#10005;</button>`
          : "<span></span>"}
      </div>`;
    }).join("");
    const card = document.createElement("div");
    card.className = "device-card";
    card.innerHTML = `
      <div class="device-head">
        <div class="device-title">
          <span class="device-name">${esc(name)}</span>
          <span class="mono device-ip">${esc(d.host)}:${d.port}</span>
          <span class="note">${esc([ident.company, ident.product, ident.version]
            .filter(Boolean).join(" · "))}</span>
          <span class="badge ${d.online ? "reg" : "stale"}"
            title="${esc(d.error || "")}">${d.online ? "online" : "no answer"}</span>
        </div>
        <div class="device-actions">
          ${d.online && (d.sources || []).length ? `<button class="icon"
            data-lawopreamp="${esc(d.host)}" data-lawoport="${d.port}"
            title="Gain, MIC/LINE, pad, low cut and +48 V of the inputs">Preamp…</button>` : ""}
          <button class="icon" data-lawobrowse="${esc(d.host)}" data-lawoport="${d.port}"
            title="Browse the Ember+ tree">Browse</button>
          <button class="icon" data-lawodel="${esc(d.host)}" data-lawoport="${d.port}"
            title="Remove device">&#10005;</button>
        </div>
      </div>
      <div class="lawo-lane">
        <div class="lane-title tx">Senders <span class="count">${senders.length}</span>
          ${d.online ? `<button class="icon" data-lawoaddsender="${esc(d.host)}"
            data-lawoport="${d.port}" title="Make a sender on this device">+</button>` : ""}</div>
        ${senderRows}
      </div>
      <div class="lawo-lane">
        <div class="lane-title rx">Receivers <span class="count">${(d.receivers || []).length}</span>
          ${d.online ? `<button class="icon" data-lawoaddreceiver="${esc(d.host)}"
            data-lawoport="${d.port}" title="Make a receiver on this device">+</button>` : ""}</div>
        ${receiverRows}
      </div>
      <div class="lawo-tree" id="tree-${esc(d.host)}-${d.port}"></div>`;
    list.appendChild(card);
    const kept = open[`tree-${d.host}-${d.port}`];
    if (kept) card.querySelector(".lawo-tree").replaceWith(kept);
  }
}

async function lawoBrowse(host, port, path, container) {
  const q = `host=${encodeURIComponent(host)}&port=${port}` +
    (path ? `&path=${encodeURIComponent(path)}` : "");
  container.innerHTML = '<div class="note">loading…</div>';
  let res;
  try {
    res = await (await fetch("/api/lawo/browse?" + q)).json();
  } catch {
    container.innerHTML = '<div class="note">connection failed</div>';
    return;
  }
  if (res.error) {
    container.innerHTML = `<div class="note">error: ${esc(res.error)}</div>`;
    return;
  }
  container.innerHTML = "";
  for (const el of res.elements) container.appendChild(lawoNode(host, port, el));
}

function lawoNode(host, port, el) {
  const row = document.createElement("div");
  row.className = "tree-row";
  const isParam = el.kind === "parameter";
  const label = esc(el.identifier || "#" + el.number);
  const desc = el.description ? ` <span class="note">${esc(el.description)}</span>` : "";
  if (isParam) {
    const v = el.value === null || el.value === undefined ? "" : el.value;
    row.innerHTML = `<span class="tree-key">${label}</span>${desc}
      <span class="tree-val mono">${esc(String(v))}</span>
      <button class="icon" data-lawoset="${esc(el.path)}"
        data-lawohost="${esc(host)}" data-lawoport="${port}"
        data-lawoval="${esc(String(v))}" title="Set value">set</button>
      <span class="note mono">${esc(el.path)}</span>`;
  } else {
    row.innerHTML = `<span class="tree-toggle" data-lawoexpand="${esc(el.path)}"
      data-lawohost="${esc(host)}" data-lawoport="${port}">▸</span>
      <span class="tree-key">${label}</span>${desc}
      <span class="note mono">${esc(el.path)}</span>
      <div class="tree-children" hidden></div>`;
  }
  return row;
}

// ---------------------------------------------------------------- Cymatic tab

let lastCymaticSig = "";

function renderCymatic(cymatic) {
  const devices = cymatic.devices || [];
  $("empty-cymatic").hidden = devices.length > 0;
  const sig = JSON.stringify(devices);
  if (sig === lastCymaticSig) return;
  lastCymaticSig = sig;
  const list = $("cymatic-list");
  list.innerHTML = "";
  const SENDING = { 2: ["ok", "Sending"], 3: ["err", "Address collision"], 6: ["err", "Error"] };
  for (const d of devices) {
    const name = d.label && d.label !== d.host ? d.label : (d.name || d.host);
    const senders = d.senders || [], receivers = d.receivers || [];
    const delay = d.delay || {};
    const ms = delay.samples ? delay.samples * delay.us_per_sample / 1000 : 0;
    const ptp = d.ptp || {};
    const senderRows = senders.map((x) => {
      const st = !x.enabled ? ["off", "Switched off on the device"]
        : (SENDING[x.status] || ["warn", "Not sending yet"]);
      return `<div class="lawo-row">
        <span class="dot ${st[0]}" title="${esc(st[1])}"></span>
        <span class="name-text">${esc(x.name)}</span>
        <span class="mono">${esc(x.multicast)}</span>
        <span class="note">${x.ttl === 64 ? "" : "TTL " + esc(String(x.ttl))}</span>
        <span></span><span></span><span></span>
      </div>`;
    }).join("");
    const receiverRows = receivers.map((r) => {
      const health = { connected: ["ok", "Receiving"], no_audio: ["err", "No packets"] }[
        r.stream_health] || (r.active ? ["warn", "Connected, no status from the device yet"]
        : ["off", "Not connected"]);
      const from = r.active ? (r.sender_name
        ? `${r.sender_name}${r.sender_device ? " · " + r.sender_device : ""}` : r.source) : "";
      return `<div class="lawo-row">
        <span class="dot ${health[0]}" title="${esc(health[1])}"></span>
        <span class="name-text">${esc(r.label)}</span>
        <span class="note" title="${esc(r.source || "")}">${esc(from || "not connected")}</span>
        <span class="mono note">ch ${r.first}–${r.first + r.channels - 1}</span>
        <span></span><span></span><span></span>
      </div>`;
    }).join("");
    const card = document.createElement("div");
    card.className = "device-card";
    card.innerHTML = `
      <div class="device-head">
        <div class="device-title">
          <span class="device-name">${esc(name)}</span>
          <span class="mono device-ip">${esc(d.host)}</span>
          <span class="note">${esc([d.manufacturer, d.model, d.version]
            .filter(Boolean).join(" · "))}</span>
          <span class="badge ${d.online ? "reg" : "stale"}"
            title="${esc(d.error || "")}">${d.online ? "online" : "no answer"}</span>
          ${ptp.state ? `<span class="note" title="Grandmaster ${esc(ptp.grandMasterID || "")}">PTP ${
            esc(String(ptp.state).toLowerCase())}</span>` : ""}
          ${ms ? `<span class="note" title="Playout delay of all outputs: ${delay.samples
            } samples. Set over NMOS (link offset).">${ms.toFixed(ms % 1 ? 1 : 0)} ms</span>` : ""}
        </div>
        <div class="device-actions">
          ${senders.some((x) => x.ttl !== 64) ? `<button class="icon" data-cymttl="${esc(d.host)}"
            title="Set the multicast TTL of the senders and of PTP to 64">TTL→64</button>` : ""}
          <button class="icon" data-cymdel="${esc(d.host)}"
            title="Remove device">&#10005;</button>
        </div>
      </div>
      <div class="lawo-lane">
        <div class="lane-title tx">Senders <span class="count">${senders.length}</span></div>
        ${senderRows}
      </div>
      <div class="lawo-lane">
        <div class="lane-title rx">Receivers <span class="count">${receivers.length}</span>
          <label class="note" title="How many output channels of the device make one NMOS receiver. Changing it makes new receivers; their connections are taken over from the device.">
            channels per receiver
            <select data-cymgroup="${esc(d.host)}">${[1, 2, 4, 8, 16, 24].concat(
              [1, 2, 4, 8, 16, 24].includes(d.rx_group) ? [] : [d.rx_group]).map((n) =>
              `<option value="${n}"${n === d.rx_group ? " selected" : ""}>${n}</option>`).join("")}
            </select></label></div>
        ${receiverRows}
      </div>`;
    list.appendChild(card);
  }
}

// ---------------------------------------------------------------- helpers

// Level meter: one bar per Dante channel, filled in by pollLevels(). It stays
// hidden while the device reports no levels.
function meter(ip, dir, channels) {
  if (!ip || !channels || !channels.length) return "";
  return `<span class="meter" data-meter="${esc(ip)}|${dir}|${channels.join(",")}" hidden>${
    channels.map(() => "<i></i>").join("")}</span>`;
}

const METER_FLOOR = -60;          // dBFS at the bottom of a bar
let levels = {};                  // device ip -> {tx: [dBFS | null], rx: [...]}

function applyLevels() {
  for (const el of document.querySelectorAll(".meter")) {
    const [ip, dir, list] = el.dataset.meter.split("|");
    const values = (levels[ip] || {})[dir];
    el.hidden = !values;
    if (!values) continue;
    const text = [];
    list.split(",").forEach((ch, i) => {
      const db = values[ch - 1];
      const bar = el.children[i];
      const on = db !== null && db !== undefined;
      bar.style.setProperty("--l", on
        ? Math.max(6, Math.min(100, (1 - db / METER_FLOOR) * 100)) + "%" : "0%");
      bar.className = !on ? "" : db > -6 ? "hot" : db > -18 ? "warm" : "";
      text.push(`ch ${ch}: ${on ? db + " dBFS" : "silent"}`);
    });
    el.title = text.join(" · ");
  }
}

async function pollLevels() {
  if (document.hidden || !document.querySelector(".meter")) return;
  try {
    levels = await (await fetch("/api/levels")).json();
  } catch {
    levels = {};
  }
  applyLevels();
}

// Signal indicator from the device's metering (Dante Controller's speaker
// icon): green = signal, dim = silence, nothing = device reports no levels.
function signalIcon(signal) {
  if (signal === true) return '<span class="sig on" role="img" title="signal present" aria-label="signal present"></span>';
  if (signal === false) return '<span class="sig off" role="img" title="no signal (silence)" aria-label="no signal"></span>';
  return "";
}

// Device type as the device itself reports it ("Neutrik-AG NA2-IO-DPRO"); until
// that has arrived, the short model id from discovery ("DIOUSBC").
function deviceType(d) {
  if (!d.product) return d.model || "";
  const maker = d.manufacturer || "";
  const first = maker.toLowerCase().split(/[\s-]/)[0];
  return maker && !d.product.toLowerCase().startsWith(first)
    ? maker + " " + d.product : d.product;
}

// Everything known about a device's clock, one fact per line: shown when the
// pointer rests on the clock column.
function clockInfo(d) {
  const sync = { locked: "locked", leader: "leader (this device is the clock)",
                 syncing: "syncing", unlocked: "unlocked" }[d.clock_sync] || d.clock_sync;
  return [
    d.clock_ptpv2 ? "PTPv2 (AES67): " + d.clock_ptpv2 : "",
    d.clock_ptpv1 ? "PTPv1 (Dante): " + d.clock_ptpv1 : "",
    sync ? "Sync: " + sync : "",
    d.clock_role ? "Role: " + d.clock_role : "",
    d.clock_parent && d.clock_sync !== "leader" ? "Follows: " + d.clock_parent : "",
    d.clock_gm ? "Grandmaster: " + d.clock_gm : "",
    d.clock_domain != null ? "Domain: " + d.clock_domain : "",
  ].filter(Boolean).join("\n") || "The device reports no clock state";
}

// PTP state of a Dante device — Dante Controller's Sync light, per PTP version
// where the device reports its ports: an AES67 device runs PTPv1 (Dante) and
// PTPv2 (AES67) side by side.
function clockBadges(d) {
  if (!d.clock_ptpv1 && !d.clock_ptpv2) {       // no port list: one badge for the clock
    const kinds = { locked: ["reg", "PTP locked"], leader: ["reg", "PTP leader"],
      syncing: ["pending", "PTP syncing"], unlocked: ["stale", "PTP unlocked"] };
    const kind = kinds[d.clock_sync];
    return kind ? badge(kind[0], kind[1]) : "";
  }
  const one = (version, state) => {
    const name = "v" + version;        // short: the column is titled PTP
    if (state === "follower") {
      const kind = d.clock_sync === "locked" ? ["reg", "locked"]
        : d.clock_sync === "syncing" ? ["pending", "syncing"] : ["pending", "follower"];
      return badge(kind[0] + " small", `${name} ${kind[1]}`);
    }
    if (state === "leader") {
      return badge("reg small", name + " leader");
    }
    if (state === "off") {
      return badge("idle small", name + " off");
    }
    return badge((d.clock_sync === "unlocked" ? "stale" : "pending") + " small", `${name} ${esc(state)}`);
  };
  // the version the clock follows comes first; PTPv2 "off" is only worth a
  // badge on a device that runs AES67
  const shown = [[2, d.clock_ptpv2], [1, d.clock_ptpv1]]
    .filter(([v, st]) => st && (v === 1 || st !== "off" || d.aes67_enabled))
    .sort((a, b) => (b[1] === "follower") - (a[1] === "follower"));
  return shown.map(([v, st]) => one(v, st)).join("");
}

function badge(cls, text) {
  return `<span class="badge ${cls}">${text}</span>`;
}

function esc(s) {
  return (s || "").toString().replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

function ago(ts) {
  const d = Math.max(0, Date.now() / 1000 - ts);
  if (d < 5) return "now";
  if (d < 90) return Math.round(d) + "s ago";
  if (d < 5400) return Math.round(d / 60) + "m ago";
  return Math.round(d / 3600) + "h ago";
}

// ---------------------------------------------------------------- modals

function openModal(id) { $(id).hidden = false; }

// Analog level of an AVIO adapter: one of five fixed levels per channel, sent
// when it is chosen.
let levelIp = "";
function openLevel(ip, keepError) {
  const d = lastDevices.find((x) => x.ip === ip);
  if (!d || !d.avio_level) return;
  levelIp = ip;
  const a = d.avio_level, word = a.direction === "in" ? "Input" : "Output";
  $("level-title").textContent = `Analog level — ${d.name}`;
  if (!keepError) $("level-error").textContent = "";
  $("level-channels").innerHTML = Array.from({ length: a.channels }, (_, i) => {
    const ch = i + 1, was = a.set[ch];
    return `<label class="level-row">${word} ${ch}
      <select data-ch="${ch}" aria-label="Analog level of ${word.toLowerCase()} ${ch}">
        ${was ? "" : `<option value="" selected>not known yet</option>`}
        ${Object.entries(a.options).map(([k, text]) =>
          `<option value="${k}" ${String(was) === k ? "selected" : ""}>${esc(text)}</option>`).join("")}
      </select></label>`;
  }).join("");
  openModal("modal-level");
}
$("level-channels").addEventListener("change", async (e) => {
  if (!e.target.dataset.ch || !e.target.value) return;
  const r = await fetch("/api/devices/level", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip: levelIp, channel: parseInt(e.target.dataset.ch, 10),
                           level: parseInt(e.target.value, 10) }),
  });
  const res = await r.json().catch(() => ({}));
  $("level-error").textContent = r.ok ? "" : (res.message || "Request failed.");
  // the device announces the level it took about a second later
  await new Promise((done) => setTimeout(done, 1500));
  await refresh();
  openLevel(levelIp, true);
});

// Preamp of a Neutrik NA2: the address it is controlled at, then gain and
// high-pass per input. A control sends its value when it is let go.
let preampIp = "";
function openPreamp(ip, keepError) {
  const d = lastDevices.find((x) => x.ip === ip);
  if (!d || !d.preamp) return;
  preampIp = ip;
  $("preamp-title").textContent = `Preamp — ${d.name}`;
  $("preamp-address").value = d.preamp.address;
  if (!keepError) $("preamp-error").textContent = "";
  const off = d.preamp.address ? "" : "disabled";
  $("preamp-inputs").innerHTML = Array.from({ length: d.preamp.inputs }, (_, i) => {
    const ch = i + 1, was = d.preamp.channels[ch] || {};
    const gain = was.gain === undefined ? null : was.gain;
    return `<div class="preamp-row" data-ch="${ch}">
      <span class="preamp-name">Input ${ch}</span>
      <input type="range" min="0" max="67" step="1" value="${gain === null ? 0 : gain}" ${off}
        aria-label="Gain of input ${ch} in dB">
      <span class="preamp-db">${gain === null ? "not set" : gain + " dB"}</span>
      <select data-what="line" ${off} aria-label="MIC or LINE on input ${ch}">
        <option value="0" ${was.line ? "" : "selected"}>MIC</option>
        <option value="1" ${was.line ? "selected" : ""}>LINE</option></select>
      <label class="preamp-hp"><input type="checkbox" data-what="pad" ${was.pad ? "checked" : ""} ${off}> Pad</label>
      <label class="preamp-hp"><input type="checkbox" data-what="highpass" ${was.highpass ? "checked" : ""} ${off}> 80 Hz</label>
      <label class="preamp-hp"><input type="checkbox" data-what="phantom" ${was.phantom ? "checked" : ""} ${off}> +48 V</label>
    </div>`;
  }).join("");
  $("preamp-outputs").innerHTML = Array.from({ length: d.preamp.outputs || 0 }, (_, i) => {
    const ch = i + 1, was = (d.preamp.out || {})[ch] || {};
    const level = was.level === undefined ? null : was.level;
    return `<div class="preamp-row out" data-ch="${ch}">
      <span class="preamp-name">Output ${ch}</span>
      <input type="range" data-what="level" min="0" max="255" step="1" value="${level === null ? 255 : level}" ${off}
        aria-label="Level of output ${ch}">
      <span class="preamp-db">${level === null ? "not set" : Math.round(level / 2.55) + " %"}</span>
      <label class="preamp-hp"><input type="checkbox" data-what="mute" ${was.mute ? "checked" : ""} ${off}> Mute</label>
    </div>`;
  }).join("");
  openModal("modal-preamp");
}

async function preampPost(body) {
  const r = await fetch("/api/devices/preamp", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip: preampIp, ...body }),
  });
  const res = await r.json().catch(() => ({}));
  $("preamp-error").textContent = r.ok ? "" : (res.message || "Request failed.");
  await refresh();
  return r.ok;
}

$("btn-preamp-address").onclick = async () => {
  if (await preampPost({ address: $("preamp-address").value.trim() })) openPreamp(preampIp);
};
const preampInput = (e) => {
  if (e.target.type === "range") {
    e.target.closest(".preamp-row").querySelector(".preamp-db").textContent =
      e.target.dataset.what === "level" ? Math.round(e.target.value / 2.55) + " %" : e.target.value + " dB";
  }
};
$("preamp-inputs").addEventListener("input", preampInput);
$("preamp-outputs").addEventListener("input", preampInput);
const preampChange = async (e) => {
  const row = e.target.closest(".preamp-row");
  if (!row) return;
  const channel = parseInt(row.dataset.ch, 10);
  const what = e.target.dataset.what;
  if (what === "phantom" && e.target.checked &&
      !confirm(`Switch +48 V phantom power ON at input ${channel}?\n\n` +
        "Only for microphones that need it — it can damage other sources.")) {
    e.target.checked = false;
    return;
  }
  const ok = await preampPost(e.target.type === "range"
    ? { channel, [what || "gain"]: parseInt(e.target.value, 10) }
    : { channel, [what]: what === "line" ? e.target.value === "1" : e.target.checked });
  if (!ok) openPreamp(preampIp, true);  // back to what the gateway last set
};
$("preamp-inputs").addEventListener("change", preampChange);
$("preamp-outputs").addEventListener("change", preampChange);
function closeModals() {
  document.querySelectorAll(".modal-backdrop").forEach((m) => (m.hidden = true));
}

document.addEventListener("click", (e) => {
  if (e.target.matches("[data-close]")) closeModals();
  if (e.target.classList.contains("modal-backdrop")) closeModals();
});

// ---------------------------------------------------------------- add SDP

$("btn-add").onclick = () => {
  $("sdp-text").value = "";
  $("add-error").textContent = "";
  $("sdp-file").value = "";
  openModal("modal-add");
};

$("sdp-file").onchange = async (e) => {
  const file = e.target.files[0];
  if (file) $("sdp-text").value = await file.text();
};

$("btn-add-confirm").onclick = async () => {
  const sdp = $("sdp-text").value.trim();
  if (!sdp) {
    $("add-error").textContent = "Please paste an SDP or choose a file.";
    return;
  }
  const r = await fetch("/api/sdp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sdp }),
  });
  const res = await r.json();
  if (!r.ok) {
    $("add-error").textContent = res.error || "Failed to add SDP.";
    return;
  }
  closeModals();
  refresh();
};

// ---------------------------------------------------------------- add receiver

function openAddReceiver(prefillIp, prefillName) {
  $("rx-label").value = prefillName ? `${prefillName} RX 1-2` : "";
  $("rx-ip").value = prefillIp || "";
  $("rx-base").value = 1;
  $("rx-channels").value = 2;
  $("add-rx-error").textContent = "";
  openModal("modal-add-rx");
}

// receiver add is triggered from device cards (+ Add RX)

$("btn-add-rx-confirm").onclick = async () => {
  const body = {
    label: $("rx-label").value.trim(),
    dante_device_ip: $("rx-ip").value.trim(),
    dante_base_channel: parseInt($("rx-base").value, 10) || 0,
    channels: parseInt($("rx-channels").value, 10) || 2,
  };
  const r = await fetch("/api/receivers", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const res = await r.json();
  if (!r.ok) {
    $("add-rx-error").textContent = res.error || "Failed to add receiver.";
    return;
  }
  closeModals();
  refresh();
};

// ---------------------------------------------------------------- channel matrix
// Stream channels across, the module (Dante) channels of a receiver down — for
// a virtual device those of all its receivers. A click marks; Apply sends.

let matrix = null;      // { rows: [{ id, label, sub, base, was: [..], now: [..] }], cols }

function openMatrix(id) {
  const all = window._lastReceivers || [];
  const rx = all.find((r) => r.nmos_id === id);
  if (!rx) return;
  const group = (rx.members || []).length > 0;
  const shown = group ? rx.members.map((m) => all.find((r) => r.nmos_id === m)).filter(Boolean) : [rx];
  const rows = shown.map((r) => ({
    id: r.nmos_id, label: r.label, base: r.dante_base_channel,
    sub: `${r.device_name || r.dante_device_ip} · ${r.channels} ch`,
    was: sourcesOf(r).slice(), now: sourcesOf(r).slice() }));
  const used = Math.max(0, ...rows.flatMap((r) => r.now));
  matrix = { rows, cols: Math.max(8, used, group ? rx.channels : 0), tx: false, names: {} };
  $("matrix-title").textContent = rx.label;
  $("matrix-sub").textContent = group
    ? `Virtual device · ${rows.length} receivers`
    : `${rows[0].sub}${rx.group ? " · in " + rx.group : ""}`;
  $("matrix-error").textContent = "";
  drawMatrix();
  openModal("modal-matrix");
}

// A sender: the TX channels of its device across, the channels of the stream
// down. Every stream channel carries one TX channel, each TX channel once.
function openSenderMatrix(hash) {
  const s = (window._lastStreams || []).find((x) => x.hash === hash);
  if (!s || !s.tx_channels) return;
  const dev = (window._lastDevices || []).find((x) => x.ip === s.src_ip) || {};
  matrix = { tx: true, names: dev.tx_names || {},
    cols: Math.max(dev.tx_channels || 0, ...s.tx_channels),
    rows: [{ id: s.hash, label: s.name || s.mcast, base: 1,
      sub: `${dev.name || s.src_ip} · ${s.tx_channels.length} ch`,
      was: s.tx_channels.slice(), now: s.tx_channels.slice() }] };
  $("matrix-title").textContent = s.name || s.mcast;
  $("matrix-sub").textContent = `Sender on ${dev.name || s.src_ip} · ${s.mcast}:${s.port}`;
  $("matrix-error").textContent = "";
  drawMatrix();
  openModal("modal-matrix");
}

function drawMatrix() {
  const { rows, cols, tx, names } = matrix;
  const head = Array.from({ length: cols }, (_, i) =>
    `<th scope="col" title="${esc(names[i + 1] || "")}">${i + 1}</th>`).join("");
  const body = rows.map((r, ri) => r.now.map((src, ci) => `<tr${ci === 0 ? ' class="first"' : ""}>
      ${ci === 0 ? `<th scope="rowgroup" rowspan="${r.now.length}" class="mx-rx">
        <b>${esc(r.label)}</b><span class="note">${esc(r.sub)}</span></th>` : ""}
      <th scope="row" class="mx-ch">${r.base + ci}</th>
      ${Array.from({ length: cols }, (_, k) => `<td><button type="button" class="mx-cell${
        src === k + 1 ? " on" : ""}${r.was[ci] === k + 1 && src !== k + 1 ? " was" : ""}"
        data-mx="${ri},${ci},${k + 1}" aria-pressed="${src === k + 1}"
        aria-label="${esc(r.label)} ${tx ? `stream channel ${ci + 1} carries TX channel ${k + 1}`
          : `module channel ${r.base + ci} takes stream channel ${k + 1}`}"
        ></button></td>`).join("")}
    </tr>`).join("")).join("");
  $("matrix-grid").innerHTML = `<table class="mx">
    <thead><tr><td colspan="2" class="mx-corner">${tx ? "Device TX channel →<br>Stream channel ↓"
      : "Stream channel →<br>Module channel ↓"}</td>${head}</tr></thead>
    <tbody>${body}</tbody></table>`;
  const changed = rows.filter((r) => r.now.join() !== r.was.join()).length;
  $("btn-matrix-apply").disabled = !changed;
  $("matrix-note").textContent = tx
    ? (changed ? "Apply creates the flow again on the device — audio stops for a moment at every receiver."
      : "Click a square to choose the TX channel a stream channel carries. Each TX channel goes in once.")
    : changed
      ? `${changed} receiver${changed > 1 ? "s" : ""} changed — a running connection is made again on Apply.`
      : "Click a square to choose the stream channel; click it again for none.";
}

$("matrix-grid").addEventListener("click", (e) => {
  const cell = e.target.closest("[data-mx]");
  if (!cell || !matrix) return;
  const [ri, ci, col] = cell.dataset.mx.split(",").map(Number);
  const row = matrix.rows[ri];
  if (matrix.tx) {
    // each TX channel once: the stream channel that had it takes ours instead
    const other = row.now.indexOf(col);
    if (other >= 0 && other !== ci) row.now[other] = row.now[ci];
    row.now[ci] = col;
  } else {
    row.now[ci] = row.now[ci] === col ? 0 : col;
  }
  drawMatrix();
  const again = $("matrix-grid").querySelector(`[data-mx="${ri},${ci},${col}"]`);
  if (again) again.focus();
});

$("btn-matrix-apply").onclick = async () => {
  $("btn-matrix-apply").disabled = true;
  try {
    for (const row of matrix.rows) {
      if (row.now.join() === row.was.join()) continue;
      const r = await fetch(matrix.tx ? "/api/stream/" + row.id + "/channels"
        : "/api/receiver/" + row.id + "/channels", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(matrix.tx ? { tx_channels: row.now } : { stream_channels: row.now }),
      });
      if (!r.ok) {
        const res = await r.json().catch(() => ({}));
        $("matrix-error").textContent = `${row.label}: ` +
          (res.message || res.error || "could not set the stream channels");
        refresh();
        return drawMatrix();
      }
      row.was = row.now.slice();
    }
    closeModals();
    refresh();
  } catch {
    $("matrix-error").textContent = "The gateway did not answer.";
    drawMatrix();
  }
};

// ---------------------------------------------------------------- virtual device

$("btn-add-virtual").onclick = () => {
  const receivers = (window._lastReceivers || []).filter((r) => r.dante_device_ip);
  $("virtual-label").value = "";
  $("virtual-error").textContent = "";
  $("virtual-members").innerHTML = receivers.length ? receivers.map((r) => {
    const last = r.dante_base_channel + r.channels - 1;
    const taken = r.group ? ` <span class="note">in ${esc(r.group)}</span>` : "";
    return `<label class="pick${r.group ? " taken" : ""}">
      <input type="checkbox" value="${r.nmos_id}" ${r.group ? "disabled" : ""}>
      <span class="pick-name"><b>${esc(r.label)}</b>${taken}
        <span class="note">${esc(r.device_name || r.dante_device_ip)} · ch ${
          r.dante_base_channel}${r.channels > 1 ? "–" + last : ""}</span></span>
      <span class="pick-map" data-for="${r.nmos_id}" data-was="${sourcesOf(r).join(",")}">${
        sourcesOf(r).map((src, i) => `<span class="pick-ch">
          <select aria-label="Stream channel for ${esc(r.label)}, module channel ${r.dante_base_channel + i}"
            ${r.group ? "disabled" : ""}>${streamOptions(src)}</select>
          <span>→ module ch ${r.dante_base_channel + i}</span></span>`).join("")}</span>
    </label>`;
  }).join("") : `<div class="lane-empty">There are no receivers yet. Add one on a device first (the + in its Receivers line).</div>`;
  openModal("modal-virtual");
};

// the stream channel each module (Dante) channel of a receiver takes
function sourcesOf(r) {
  return (r.stream_channels || []).length ? r.stream_channels
    : Array.from({ length: r.channels }, (_, i) => i + 1);
}

function streamOptions(selected) {
  const top = Math.max(8, selected);
  let html = `<option value="0"${selected ? "" : " selected"}>nothing</option>`;
  for (let n = 1; n <= top; n++) {
    html += `<option value="${n}"${n === selected ? " selected" : ""}>Stream ch ${n}</option>`;
  }
  return html;
}

$("btn-virtual-confirm").onclick = async () => {
  const fail = (msg) => { $("virtual-error").textContent = msg; };
  const label = $("virtual-label").value.trim();
  const picked = [...$("virtual-members").querySelectorAll("input[type=checkbox]:checked")]
    .map((c) => c.value);
  if (!label) return fail("Give the virtual device a name.");
  if (!picked.length) return fail("Tick at least one receiver.");
  $("btn-virtual-confirm").disabled = true;
  try {
    await addVirtual(label, picked, fail);
  } catch {
    fail("The gateway did not answer.");
  } finally {
    $("btn-virtual-confirm").disabled = false;
  }
};

async function addVirtual(label, picked, fail) {
  // first the stream channels that were changed here, then the device itself
  for (const id of picked) {
    const box = $("virtual-members").querySelector(`.pick-map[data-for="${id}"]`);
    const chosen = [...box.querySelectorAll("select")].map((s) => Number(s.value));
    if (chosen.join(",") === box.dataset.was) continue;
    const r = await fetch("/api/receiver/" + id + "/channels", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ stream_channels: chosen }),
    });
    if (!r.ok) return fail((await r.json()).message || "Could not set the stream channels.");
  }
  const r = await fetch("/api/virtual", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ label, members: picked }),
  });
  const res = await r.json();
  if (!r.ok) return fail(res.error || res.message || "Could not add the virtual device.");
  view.open.add("virtual:" + res.nmos_id);
  saveView();
  closeModals();
  refresh();
}

// ---------------------------------------------------------------- create TX flow

let txDeviceIp = "";

function openCreateTx(ip, name) {
  txDeviceIp = ip;
  $("tx-devname").textContent = `${name} (${ip})`;
  // one tick box per TX channel of the device, named like on the device
  const info = (window._lastDevices || []).find((x) => x.ip === ip) || {};
  const count = info.tx_channels || 2;
  const names = info.tx_names || {};
  $("tx-channels").innerHTML = Array.from({ length: count }, (_, i) => i + 1).map((ch) =>
    `<label class="checkline"><input type="checkbox" value="${ch}" ${ch <= 2 ? "checked" : ""}>
       ${ch}${names[ch] ? " · " + esc(names[ch]) : ""}</label>`).join("");
  $("tx-port").value = 5004;
  $("tx-name").value = "";
  // an address no known stream uses yet (two flows cannot share one)
  const dev = (window._lastDevices || []).find((x) => x.ip === ip);
  $("tx-mcast").value = (dev && dev.tx_suggest) || "239.69.1.1";
  $("tx-error").textContent = "";
  openModal("modal-tx");
}

$("btn-tx-confirm").onclick = async () => {
  const channels = [...$("tx-channels").querySelectorAll("input:checked")]
    .map((box) => parseInt(box.value, 10));
  if (!channels.length) {
    $("tx-error").textContent = "Select at least one TX channel.";
    return;
  }
  const body = {
    ip: txDeviceIp,
    channels,
    multicast: $("tx-mcast").value.trim(),
    port: parseInt($("tx-port").value, 10) || 5004,
    name: $("tx-name").value.trim(),
  };
  $("btn-tx-confirm").disabled = true;       // one click, one flow
  const r = await fetch("/api/devices/tx", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const res = await r.json();
  $("btn-tx-confirm").disabled = false;
  if (!r.ok) {
    $("tx-error").textContent = res.message || "Failed to create flow.";
    return;
  }
  closeModals();
  refresh();
};

// ---------------------------------------------------------------- settings

let cfgSnapshot = {};
$("btn-settings").onclick = async () => {
  $("settings-error").textContent = "";
  const cfg = await (await fetch("/api/config")).json();
  cfgSnapshot = cfg;
  $("cfg-sap-enabled").checked = cfg.sap_enabled !== false;
  $("cfg-dante-enabled").checked = cfg.dante_enabled !== false;
  $("cfg-lawo-enabled").checked = cfg.lawo_enabled !== false;
  $("cfg-cymatic-enabled").checked = cfg.cymatic_enabled !== false;
  $("cfg-auto-rx").checked = cfg.auto_rx !== false;
  $("cfg-auto-tx").checked = cfg.auto_tx !== false;
  $("cfg-auto-aes67").checked = cfg.auto_aes67 === true;
  $("cfg-default-latency").value = cfg.default_aes67_latency_us
    ? fmtMs(cfg.default_aes67_latency_us) : "";
  $("cfg-disable-ptpv1").checked = cfg.disable_ptpv1 === true;
  $("cfg-registrar").value = cfg.registrar;
  $("cfg-dnsdomain").value = cfg.dns_sd_domain || "";
  $("cfg-autoreg").checked = !!cfg.auto_registrar;
  $("discover-results").innerHTML = "";
  openModal("modal-settings");
};

$("btn-settings-save").onclick = async () => {
  const latencyText = $("cfg-default-latency").value.trim().replace(",", ".");
  const latencyMs = latencyText === "" ? 0 : parseFloat(latencyText);
  if (isNaN(latencyMs) || latencyMs < 0) {
    alert("Default AES67 latency must be a number of milliseconds, or empty.");
    return;
  }
  const disablePtpv1 = $("cfg-disable-ptpv1").checked;
  if (disablePtpv1 && !cfgSnapshot.disable_ptpv1 &&
      !confirm("Disable PTPv1 on EVERY device with PTPv2 on?\n\n" +
        "This switches the Dante-native clock off on those devices as they " +
        "are scanned. Only for a pure AES67/ST-2110 island. Any device that " +
        "clocks a Dante network would lose sync. PTPv2 stays on.")) return;
  const body = {
    default_aes67_latency_us: Math.round(latencyMs * 1000),
    disable_ptpv1: disablePtpv1,
    sap_enabled: $("cfg-sap-enabled").checked,
    dante_enabled: $("cfg-dante-enabled").checked,
    lawo_enabled: $("cfg-lawo-enabled").checked,
    cymatic_enabled: $("cfg-cymatic-enabled").checked,
    auto_rx: $("cfg-auto-rx").checked,
    auto_tx: $("cfg-auto-tx").checked,
    auto_aes67: $("cfg-auto-aes67").checked,
    registrar: $("cfg-registrar").value.trim(),
    auto_registrar: $("cfg-autoreg").checked,
    dns_sd_domain: $("cfg-dnsdomain").value.trim(),
  };
  const r = await fetch("/api/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!r.ok) {
    const res = await r.json().catch(() => ({}));
    $("settings-error").textContent = res.error || "Failed to save settings.";
    return;
  }
  closeModals();
  refresh();
};

$("btn-discover").onclick = async () => {
  const box = $("discover-results");
  box.innerHTML = '<span class="note">Searching&hellip;</span>';
  const domain = encodeURIComponent($("cfg-dnsdomain").value.trim());
  let res;
  try {
    const r = await fetch("/api/discover?domain=" + domain);
    res = await r.json();
    if (!r.ok) throw new Error(res.error || r.statusText);
  } catch (e) {
    box.innerHTML = `<span class="note">Discovery failed: ${esc(e.message)}</span>`;
    return;
  }
  if (!res.candidates.length) {
    box.innerHTML = `<span class="note">No registry found via DNS-SD
      (domains tried: ${esc(res.domains.join(", ") || "none")})</span>`;
    return;
  }
  box.innerHTML = "";
  for (const c of res.candidates) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "candidate";
    b.textContent = `${c.name}  —  ${c.url}  (pri ${c.priority})`;
    b.onclick = () => { $("cfg-registrar").value = c.url; };
    box.appendChild(b);
  }
};

// ---------------------------------------------------------------- table actions

async function handleAction(e) {
  const btn = e.target.closest("button");
  if (!btn) return;
  const d = btn.dataset;
  if (d.menu) return;                 // the "more" button: see the listener below

  if (d.sdp) {
    const r = await fetch("/api/sdp/" + d.sdp);
    if (!r.ok) return;
    $("sdp-view-title").textContent = "SDP";
    $("sdp-view").textContent = await r.text();
    openModal("modal-sdp");
  } else if (d.rename) {
    const val = await editInPlace(btn, d.rnval || "",
      { placeholder: "the device's own name", hint: "Empty = the device's own name" });
    if (val === null || val.trim() === (d.rnval || "")) return;
    await fetch("/api/stream/" + d.rename + "/name", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: val.trim() }),
    });
    refresh();
  } else if (d.del) {
    if (!confirm("Remove this stream (and unregister it from the registry)?")) return;
    await fetch("/api/stream/" + d.del, { method: "DELETE" });
    refresh();
  } else if (d.rxrename) {
    const val = await editInPlace(btn, d.rnval || "");
    if (val === null || !val.trim() || val.trim() === d.rnval) return;
    await devicePost("/api/receiver/" + d.rxrename + "/name", { name: val.trim() });
    refresh();
  } else if (d.rxmap) {
    openMatrix(d.rxmap);
  } else if (d.txmap) {
    openSenderMatrix(d.txmap);
  } else if (d.rxdel) {
    if (!confirm("Remove this receiver (and unregister it from the registry)?")) return;
    await fetch("/api/receiver/" + d.rxdel, { method: "DELETE" });
    refresh();
  } else if (d.rxdetail) {
    const state = await (await fetch("/api/state")).json();
    const rx = (state.dante.receivers || []).find((r) => r.nmos_id === d.rxdetail);
    if (!rx) return;
    const lines = (rx.last_result || []).map((s) => {
      let l = s.step;
      if ("ack" in s) l += `   ack=${s.ack}`;
      l += "\n  " + s.hex;
      if (s.response) l += "\n  resp: " + s.response;
      return l;
    });
    $("sdp-view-title").textContent = `Last Dante commands — ${rx.label}`;
    $("sdp-view").textContent = lines.join("\n\n") || "(none)";
    openModal("modal-sdp");
  } else if (d.mkrx) {
    openAddReceiver(d.mkrx, d.mkname);
  } else if (d.createtx) {
    openCreateTx(d.createtx, d.txname);
  } else if (d.aes67on) {
    const unsure = d.aes67unknown
      ? "\n\nThis device is in another subnet, so the gateway cannot check whether it " +
        "supports AES67. If it does not, nothing happens."
      : "";
    if (!confirm(`Enable AES67 mode on ${d.devname || d.aes67on}?\n` +
      `The device must be rebooted afterwards for it to take effect.` + unsure)) return;
    if (!(await devicePost("/api/devices/aes67", { ip: d.aes67on, enabled: true }))) return;
    if (confirm(`AES67 mode sent. Reboot ${d.devname || d.aes67on} now?\n` +
      `Audio on this device is interrupted while it restarts.`)) {
      await devicePost("/api/devices/reboot", { ip: d.aes67on });
    }
    refresh();
  } else if (d.reboot) {
    if (!confirm(`Reboot ${d.devname || d.reboot}?\n` +
      `Audio on this device is interrupted while it restarts.`)) return;
    await devicePost("/api/devices/reboot", { ip: d.reboot });
    refresh();
  } else if (d.aviolevel) {
    openLevel(d.aviolevel);
    // ask the device what it is set to; its answer takes a moment
    const asked = d.aviolevel;
    fetch("/api/devices/level", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: asked }) }).catch(() => {});
    await new Promise((done) => setTimeout(done, 800));
    await refresh();
    if (levelIp === asked && !$("modal-level").hidden) openLevel(asked, true);
  } else if (d.preamp) {
    openPreamp(d.preamp);
  } else if (d.identify) {
    await devicePost("/api/devices/identify", { ip: d.identify });
    // nothing to refresh — the device just flashes its LED
  } else if (d.devrename) {
    const val = await editInPlace(btn, d.devname || "",
      { maxLength: 31, hint: "1-31 characters: A-Z a-z 0-9 and -" });
    if (val === null || val.trim() === (d.devname || "")) return;
    await devicePost("/api/devices/rename", { ip: d.devrename, name: val.trim() });
    refresh();
  } else if (d.devforget) {
    const n = Number(d.rxcount);
    const what = n ? ` and its ${n} receiver${n === 1 ? "" : "s"}` : "";
    const who = d.devname ? `${d.devname} (${d.devforget})` : d.devforget;
    if (!confirm(`Remove device ${who}${what} from this gateway?\n` +
      (d.manual ? `Its address is no longer asked.`
        : `If the device comes back it is found again, without receivers.`))) return;
    const r = await fetch("/api/devices/" + d.devforget, { method: "DELETE" });
    if (!r.ok) alert((await r.json().catch(() => ({}))).message || "Request failed.");
    refresh();
  } else if (d.devdel) {
    if (!confirm(`Remove manually added device ${d.devdel}?`)) return;
    await fetch("/api/devices/manual/" + d.devdel, { method: "DELETE" });
    refresh();
  } else if (d.latency) {
    const min = Number(d.latmin), max = Number(d.latmax);
    const range = min && max ? ` (${fmtMs(min)}–${fmtMs(max)} ms)` : "";
    const val = prompt(`AES67 receive latency for ${d.devname || d.latency} in ms${range}\n` +
      `Writes to the device immediately. Receivers that are connected on this ` +
      `device are connected again (a short dropout), so the new latency applies.`,
      fmtMs(Number(d.latval)));
    if (val === null) return;
    const ms = parseFloat(val.replace(",", "."));
    if (isNaN(ms) || ms <= 0) {
      alert("Latency must be a number of milliseconds.");
      return;
    }
    const r = await fetch("/api/devices/latency", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: d.latency, latency_us: Math.round(ms * 1000) }),
    });
    const res = await r.json();
    if (!r.ok) alert("Latency: " + (res.message || "failed to set."));
    refresh();
  } else if (d.ptpv1on) {
    const r = await fetch("/api/devices/ptpv1", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: d.ptpv1on, enabled: true }),
    });
    const res = await r.json().catch(() => ({}));
    alert(res.message || (r.ok ? "PTPv1 enabled." : "Request failed."));
    refresh();
  } else if (d.ptpv1off) {
    if (!confirm(`Disable PTPv1 (the Dante-native clock) on ${d.devname || d.ptpv1off}?\n\n` +
      `WARNING: this stops the device's Dante clock. Only do this on a pure ` +
      `AES67 / ST-2110 island where PTPv2 provides the clock. If this device ` +
      `clocks a Dante network, that network loses sync.\n\n` +
      `PTPv2 stays on. "Enable PTPv1" in the same menu switches it on again.`)) return;
    const r = await fetch("/api/devices/ptpv1", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ip: d.ptpv1off, enabled: false }),
    });
    const res = await r.json().catch(() => ({}));
    alert(res.message || (r.ok ? "PTPv1 disabled." : "Request failed."));
    refresh();
  }
}

// Rename in place: the name turns into a field where it stands. Enter saves,
// Escape or leaving the field keeps the old name. -> the new text, or null.
function editInPlace(btn, value, opts = {}) {
  const shown = btn.previousElementSibling;
  if (!shown || inlineEditing) return Promise.resolve(null);
  inlineEditing = true;
  const input = document.createElement("input");
  input.type = "text";
  input.className = "inline-edit";
  input.value = value;
  input.setAttribute("aria-label", btn.getAttribute("aria-label") || "Name");
  if (opts.placeholder) input.placeholder = opts.placeholder;
  if (opts.maxLength) input.maxLength = opts.maxLength;
  input.title = (opts.hint ? opts.hint + " · " : "") + "Enter saves, Esc cancels";
  shown.hidden = true;
  btn.hidden = true;
  shown.after(input);
  input.focus();
  input.select();
  return new Promise((resolve) => {
    const done = (result) => {
      if (!inlineEditing) return;
      inlineEditing = false;
      input.remove();
      shown.hidden = false;
      btn.hidden = false;
      resolve(result);
    };
    input.addEventListener("click", (e) => e.stopPropagation());
    input.addEventListener("keydown", (e) => {
      e.stopPropagation();
      if (e.key === "Enter") done(input.value);
      else if (e.key === "Escape") done(null);
    });
    input.addEventListener("blur", () => done(null));
  });
}

async function devicePost(path, body) {
  const r = await fetch(path, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const res = await r.json().catch(() => ({}));
  if (!r.ok) alert(res.message || "Request failed.");
  return r.ok;
}

$("device-list").addEventListener("click", handleAction);
$("sap-rows").addEventListener("click", handleAction);

$("btn-refresh-devices").onclick = async () => {
  await fetch("/api/devices/refresh", { method: "POST" });
};

// ---------------------------------------------------------------- Lawo actions

$("btn-add-lawo").onclick = () => {
  $("lawo-label").value = "";
  $("lawo-host").value = "";
  $("lawo-port").value = 9000;
  $("lawo-error").textContent = "";
  openModal("modal-lawo");
};

$("btn-lawo-confirm").onclick = async () => {
  const body = {
    label: $("lawo-label").value.trim(),
    host: $("lawo-host").value.trim(),
    port: parseInt($("lawo-port").value, 10) || 9000,
  };
  if (!body.host) { $("lawo-error").textContent = "Enter a host/IP."; return; }
  const r = await fetch("/api/lawo/device", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const res = await r.json();
  if (!r.ok) { $("lawo-error").textContent = res.message || "Failed."; return; }
  closeModals();
  lastLawoSig = "";  // force re-render
  refresh();
};

function openLawoSender(host, port) {
  const dev = (window._lawoDevices || []).find((x) => x.host === host && x.port === port);
  if (!dev) return;
  $("lawosender-dev").textContent = (dev.identity || {}).role || dev.label || host;
  $("lawosender-source").innerHTML = (dev.sources || []).map((src) =>
    `<option value="${esc(src.name)}" data-ch="${src.channels}">${esc(src.name)} (${src.channels} ch)</option>`).join("");
  $("lawosender-name").value = "";
  $("lawosender-first").value = 1;
  $("lawosender-channels").value = 2;
  $("lawosender-mcast").value = "";
  $("lawosender-port").value = 5004;
  $("lawosender-error").textContent = "";
  $("btn-lawosender-confirm").dataset.host = host;
  $("btn-lawosender-confirm").dataset.port = port;
  openModal("modal-lawosender");
}

$("btn-lawosender-confirm").onclick = async (e) => {
  const body = {
    host: e.target.dataset.host, port: parseInt(e.target.dataset.port, 10),
    name: $("lawosender-name").value.trim(),
    source: $("lawosender-source").value,
    first: parseInt($("lawosender-first").value, 10) || 1,
    channels: parseInt($("lawosender-channels").value, 10) || 2,
    multicast: $("lawosender-mcast").value.trim(),
    rtp_port: parseInt($("lawosender-port").value, 10) || 5004,
  };
  const r = await fetch("/api/lawo/sender", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const res = await r.json();
  if (!r.ok) { $("lawosender-error").textContent = res.message || "Failed."; return; }
  closeModals();
  lastLawoSig = "";
  refresh();
};

// The preamp of a Lawo device: the values are read from the device when the
// dialog opens and after every change.
let lawoPreampAt = null;

function drawLawoPreamp(p) {
  const lowcut = p.lowcut_options || [];
  $("lawopreamp-inputs").innerHTML = (p.inputs || []).map((c) => {
    const what = c.line ? "line_gain" : "mic_gain";
    const [min, max] = p[what] || [0, 0];
    const mic = c.line ? "disabled" : "";
    return `<div class="preamp-row lawo" data-ch="${c.channel}">
      <span class="preamp-name">Input ${c.channel}</span>
      <input type="range" data-what="${what}" min="${min}" max="${max}" step="0.5"
        value="${c[what]}" aria-label="Gain of input ${c.channel} in dB">
      <span class="preamp-db">${c[what]} dB</span>
      <select data-what="line" aria-label="MIC or LINE on input ${c.channel}">
        <option value="0" ${c.line ? "" : "selected"}>MIC</option>
        <option value="1" ${c.line ? "selected" : ""}>LINE</option></select>
      <label class="preamp-hp"><input type="checkbox" data-what="pad" ${c.pad ? "checked" : ""} ${mic}> Pad</label>
      <select data-what="lowcut" ${mic} aria-label="Low cut of input ${c.channel}">
        ${lowcut.map((name, i) => `<option value="${i}" ${i === c.lowcut ? "selected" : ""}>${
          esc(name === "disabled" ? "no low cut" : name)}</option>`).join("")}</select>
      <label class="preamp-hp" title="${c.overload ? "The device reports a phantom power overload" : ""}">
        <input type="checkbox" data-what="phantom" ${c.phantom ? "checked" : ""} ${mic}> +48 V${
          c.overload ? " ⚠" : ""}</label>
    </div>`;
  }).join("");
}

async function openLawoPreamp(host, port) {
  const dev = (window._lawoDevices || []).find((x) => x.host === host && x.port === port) || {};
  lawoPreampAt = { host, port };
  $("lawopreamp-title").textContent = `Preamp — ${(dev.identity || {}).role || dev.label || host}`;
  $("lawopreamp-inputs").innerHTML = '<div class="note">reading the device…</div>';
  $("lawopreamp-error").textContent = "";
  openModal("modal-lawopreamp");
  const r = await fetch(`/api/lawo/preamp?host=${encodeURIComponent(host)}&port=${port}`);
  const res = await r.json().catch(() => ({}));
  if (!r.ok) {
    $("lawopreamp-inputs").innerHTML = "";
    $("lawopreamp-error").textContent = res.message || "The device does not answer.";
    return;
  }
  drawLawoPreamp(res);
}

$("lawopreamp-inputs").addEventListener("input", (e) => {
  if (e.target.type === "range") {
    e.target.closest(".preamp-row").querySelector(".preamp-db").textContent = e.target.value + " dB";
  }
});
$("lawopreamp-inputs").addEventListener("change", async (e) => {
  const row = e.target.closest(".preamp-row");
  const what = e.target.dataset.what;
  if (!row || !what || !lawoPreampAt) return;
  let value = e.target.type === "checkbox" ? e.target.checked
    : e.target.type === "range" ? parseFloat(e.target.value)
      : what === "line" ? e.target.value === "1" : parseInt(e.target.value, 10);
  if (what === "phantom" && value
      && !confirm(`Switch +48 V phantom power ON for input ${row.dataset.ch}?`)) {
    e.target.checked = false;
    return;
  }
  const r = await fetch("/api/lawo/preamp", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...lawoPreampAt, channel: parseInt(row.dataset.ch, 10), what, value }),
  });
  const res = await r.json().catch(() => ({}));
  $("lawopreamp-error").textContent = r.ok ? "" : (res.message || "Request failed.");
  if (r.ok) drawLawoPreamp(res);             // what the device has now
});

function openLawoReceiver(host, port) {
  const dev = (window._lawoDevices || []).find((x) => x.host === host && x.port === port);
  if (!dev) return;
  $("lawoRx-dev").textContent = (dev.identity || {}).role || dev.label || host;
  $("lawoRx-output").innerHTML = (dev.outputs || []).map((o) =>
    `<option value="${esc(o.name)}">${esc(o.name)} (${o.channels} outputs)</option>`).join("");
  // the first output no receiver plays on yet
  const out = (dev.outputs || [])[0];
  const free = out ? (out.inputs || []).findIndex((src) => !src) : -1;
  $("lawoRx-name").value = "";
  $("lawoRx-first").value = free < 0 ? 1 : free + 1;
  $("lawoRx-channels").value = 2;
  $("lawoRx-error").textContent = "";
  $("btn-lawoRx-confirm").dataset.host = host;
  $("btn-lawoRx-confirm").dataset.port = port;
  openModal("modal-lawoRx");
}

$("btn-lawoRx-confirm").onclick = async (e) => {
  const body = {
    host: e.target.dataset.host, port: parseInt(e.target.dataset.port, 10),
    name: $("lawoRx-name").value.trim(),
    output: $("lawoRx-output").value,
    first: parseInt($("lawoRx-first").value, 10) || 1,
    channels: parseInt($("lawoRx-channels").value, 10) || 2,
  };
  const r = await fetch("/api/lawo/receiver", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const res = await r.json();
  if (!r.ok) { $("lawoRx-error").textContent = res.message || "Failed."; return; }
  closeModals();
  lastLawoSig = "";
  refresh();
};

// ---------------------------------------------------------------- Cymatic actions

$("btn-add-cymatic").onclick = () => {
  $("cym-label").value = "";
  $("cym-host").value = "";
  $("cym-error").textContent = "";
  openModal("modal-cymatic");
};

$("btn-cym-confirm").onclick = async () => {
  const body = { label: $("cym-label").value.trim(), host: $("cym-host").value.trim() };
  if (!body.host) { $("cym-error").textContent = "Enter an address."; return; }
  const r = await fetch("/api/cymatic/device", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const res = await r.json();
  if (!r.ok) { $("cym-error").textContent = res.message || "Failed."; return; }
  closeModals();
  lastCymaticSig = "";
  refresh();
};

$("cymatic-list").addEventListener("change", async (e) => {
  const sel = e.target.closest("[data-cymgroup]");
  if (!sel) return;
  const r = await fetch("/api/cymatic/group", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ host: sel.dataset.cymgroup, channels: Number(sel.value) }),
  });
  if (!r.ok) alert("Not changed: " + ((await r.json()).error || r.statusText));
  lastCymaticSig = "";
  setTimeout(refresh, 1500);
});

$("cymatic-list").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-cymttl],[data-cymdel]");
  if (!btn) return;
  const d = btn.dataset;
  if (d.cymttl) {
    const r = await fetch("/api/cymatic/ttl", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host: d.cymttl }),
    });
    const res = await r.json();
    if (!r.ok) alert("TTL set failed: " + (res.error || r.statusText));
    else alert("TTL set to 64" + (res.changed && res.changed.length
      ? " (" + res.changed.join(", ") + ")" : " (already 64)"));
    refresh();
  } else if (d.cymdel) {
    if (!confirm(`Remove Cymatic device ${d.cymdel}?`)) return;
    await fetch("/api/cymatic/device/" + encodeURIComponent(d.cymdel), { method: "DELETE" });
    lastCymaticSig = "";
    refresh();
  }
});

$("lawo-list").addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-lawobrowse],[data-lawoexpand],[data-lawoset],[data-lawodel],"
    + "[data-lawoaddsender],[data-lawosenderdel],[data-lawosdp],"
    + "[data-lawoaddreceiver],[data-lawo-rxdel],[data-lawopreamp]");
  if (!btn) return;
  const d = btn.dataset;

  if (d.lawopreamp) return openLawoPreamp(d.lawopreamp, parseInt(d.lawoport, 10));

  if (d.lawoaddreceiver) return openLawoReceiver(d.lawoaddreceiver, parseInt(d.lawoport, 10));
  if (d.lawoRxdel) {
    if (!confirm(`Delete receiver ${d.lawoname} on the Lawo device? Its outputs go silent.`)) return;
    await fetch("/api/receiver/" + d.lawoRxdel, { method: "DELETE" });
    lastLawoSig = "";
    return refresh();
  }

  if (d.lawoaddsender) return openLawoSender(d.lawoaddsender, parseInt(d.lawoport, 10));
  if (d.lawosdp) {
    const r = await fetch("/api/sdp/" + d.lawosdp);
    return alert(r.ok ? (await r.json()).sdp : "SDP not available.");
  }
  if (d.lawosenderdel) {
    if (!confirm(`Delete sender ${d.lawoname} on the Lawo device? Its stream stops.`)) return;
    await fetch("/api/stream/" + d.lawosenderdel, { method: "DELETE" });
    lastLawoSig = "";
    return refresh();
  }

  if (d.lawobrowse) {
    lawoBrowse(d.lawobrowse, d.lawoport,
      null, document.getElementById(`tree-${d.lawobrowse}-${d.lawoport}`));
  } else if (d.lawoexpand) {
    const children = btn.parentElement.querySelector(".tree-children");
    if (!children.hidden) { children.hidden = true; btn.textContent = "▸"; return; }
    children.hidden = false; btn.textContent = "▾";
    if (!children.dataset.loaded) {
      children.dataset.loaded = "1";
      lawoBrowse(d.lawohost, d.lawoport, d.lawoexpand, children);
    }
  } else if (d.lawoset) {
    const val = prompt(`Set ${d.lawoset}`, d.lawoval);
    if (val === null) return;
    const isNum = /^-?\d+$/.test(val.trim());
    const r = await fetch("/api/lawo/set", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host: d.lawohost, port: parseInt(d.lawoport, 10),
        path: d.lawoset, value: isNum ? parseInt(val, 10) : val,
        type: isNum ? "int" : "string" }),
    });
    if (!r.ok) alert("Set failed: " + ((await r.json()).error || r.statusText));
  } else if (d.lawodel) {
    if (!confirm(`Remove Lawo device ${d.lawodel}:${d.lawoport}?`)) return;
    await fetch(`/api/lawo/device/${d.lawodel}/${d.lawoport}`, { method: "DELETE" });
    lastLawoSig = "";
    refresh();
  }
});

$("btn-add-device").onclick = () => {
  $("dev-ip").value = "";
  $("dev-error").textContent = "";
  openModal("modal-device");
};

$("btn-device-confirm").onclick = async () => {
  const ip = $("dev-ip").value.trim();
  if (!ip) { $("dev-error").textContent = "Enter a device IP."; return; }
  const r = await fetch("/api/devices/manual", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ip }),
  });
  const res = await r.json();
  if (!r.ok) { $("dev-error").textContent = res.message || "Failed to add device."; return; }
  closeModals();
  refresh();
};

$("btn-copy-sdp").onclick = () => {
  navigator.clipboard.writeText($("sdp-view").textContent);
};

// ---------------------------------------------------------------- misc

$("btn-toggle").onclick = async () => {
  await fetch(running ? "/api/stop" : "/api/start", { method: "POST" });
  refresh();
};

$("log-toggle").onclick = () => {
  const log = $("log");
  log.hidden = !log.hidden;
  $("log-arrow").innerHTML = log.hidden ? "&#9662;" : "&#9652;";
};

// a fresh list has empty meters: fill them from the last levels at once
refresh().then(applyLevels);
setInterval(() => refresh().then(applyLevels), 2000);
setInterval(pollLevels, 500);

// ---------------------------------------------------- description and tags

let notesTarget = "";

document.addEventListener("click", (e) => {
  const find = e.target.closest("[data-tagfind]");
  if (find) {                                   // show everything with this tag
    $("device-search").value = find.dataset.tagfind;
    view.query = find.dataset.tagfind;
    redrawDevices();
    return;
  }
  const open = e.target.closest("[data-notes]");
  if (!open) return;
  const n = notesIndex[open.dataset.notes];
  if (!n) return;
  notesTarget = open.dataset.notes;
  $("notes-title").textContent = n.label || "unnamed";
  $("notes-description").value = n.description;
  $("notes-tags").value = tagLines(n.tags).join("\n");
  const inherited = tagLines(n.device_tags);
  $("notes-inherited").textContent = inherited.length
    ? "From the device: " + inherited.join(" · ") : "";
  $("notes-error").textContent = "";
  openModal("modal-notes");
  $("notes-tags").focus();
});

$("btn-notes-save").addEventListener("click", async () => {
  const tags = {};
  for (const line of $("notes-tags").value.split("\n")) {
    if (!line.trim()) continue;
    const at = line.indexOf(":");
    const name = (at < 0 ? line : line.slice(0, at)).trim();
    if (!name) { $("notes-error").textContent = "A tag needs a name before the colon."; return; }
    tags[name] = at < 0 ? [] : line.slice(at + 1).split(",").map((v) => v.trim()).filter(Boolean);
  }
  const r = await fetch("/api/notes/" + notesTarget, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ description: $("notes-description").value.trim(), tags }),
  });
  if (!r.ok) {
    $("notes-error").textContent = (await r.json().catch(() => ({}))).message || "Request failed.";
    return;
  }
  closeModals();
  refresh();
});
