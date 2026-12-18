-- dante_control.lua — Wireshark dissector for the control traffic of Dante devices
--
--   ARC      UDP 4440               commands and queries (flows, subscriptions, settings)
--   ConMon   UDP 8700 / 8702 / 8708 settings, status messages, heartbeat
--
-- Everything here was worked out from our own network captures. It is not
-- official, not complete, and not affiliated with Audinate. A "?" in a label
-- marks a reading that fits every capture we have but is not proven; bytes
-- nobody has explained yet are shown as "not decoded".
--
-- Command and setting names that we did not confirm from our own captures are
-- taken from the open-source netaudio project
-- (github.com/chris-ritsen/network-audio-controller), which documents the ARC
-- opcodes, result codes, protocol families and setting identifiers.
--
-- Install: copy this file into the folder Wireshark lists under
--   Help > About Wireshark > Folders > "Personal Lua Plugins"
-- and restart Wireshark (or press Ctrl+Shift+L / Cmd+Shift+L).
-- Display filters: dante_arc, dante_cm, dante_arc.opcode == 0x2601, dante_arc.refused

local arc = Proto("dante_arc", "Dante device control (ARC)")
local cm = Proto("dante_cm", "Dante settings and status (ConMon)")

-- ---------------------------------------------------------------------------
-- helpers
-- ---------------------------------------------------------------------------
local function u8(tvb, o) return tvb(o, 1):uint() end
local function u16(tvb, o) return tvb(o, 2):uint() end
local function u32(tvb, o) return tvb(o, 4):uint() end
local function has(tvb, o, n) return o >= 0 and o + n <= tvb:len() end
local function hasbit(v, bit) return math.floor(v / bit) % 2 == 1 end
local function hex16(v) return string.format("0x%04x", v) end

local function ms(ns)
  local v = ns / 1000000
  if v == math.floor(v) then return string.format("%d ms", v) end
  return string.format("%.3f ms", v)
end

local function cstring(tvb, o, maxlen)
  -- NUL-terminated text starting at o; returns range and text
  local len = tvb:len()
  local e = o
  local stop = math.min(len, o + (maxlen or len))
  while e < stop and u8(tvb, e) ~= 0 do e = e + 1 end
  if e == o then return nil, "" end
  return tvb(o, e - o), tvb(o, e - o):string()
end

-- ---------------------------------------------------------------------------
-- ARC (UDP 4440)
-- ---------------------------------------------------------------------------
-- Protocol families. The common/classic ones we confirmed from captures; the
-- 2729/280c/280f variants and CMC are named after the open-source netaudio
-- project (github.com/chris-ritsen/network-audio-controller), which documents
-- the ARC protocol identifiers.
local VARIANTS = {
  [0x27ff] = "ARC basic commands",
  [0x2729] = "ARC (netaudio: Arc2729)",
  [0x2801] = "ARC classic flow commands",
  [0x2809] = "ARC newer commands (AES67)",
  [0x280c] = "ARC (netaudio: Arc280C)",
  [0x280f] = "ARC (netaudio: Arc280F)",
  [0x1200] = "CMC (control & monitoring)",
}

-- Result codes (netaudio NetaudioResultCode)
local STATUS = {
  [0x0000] = "request",
  [0x0001] = "OK",
  [0x0022] = "error (request too short / rejected)",
  [0x0030] = "refused: frontend unavailable (device does not take this command)",
  [0x8112] = "OK (more pages follow)",
}

-- Command names. Those not confirmed from our own captures are taken from the
-- open-source netaudio project's opcode table.
local OPCODES = {
  [0x1000] = "Read channel counts",
  [0x1001] = "Set device name / CMC register",
  [0x1002] = "Read device name",
  [0x1003] = "Read device information",
  [0x1100] = "Read device settings",
  [0x1101] = "Write device setting",
  [0x1102] = "Read property directory",
  [0x1f01] = "Store current configuration",
  [0x2000] = "Read TX channels",
  [0x2010] = "Read TX channel names",
  [0x2011] = "Unknown TX command 0x2011",
  [0x2013] = "Set TX channel name",
  [0x2032] = "Query transmit channel capabilities",
  [0x2200] = "Read TX flow list",
  [0x2201] = "Create multicast TX flow (classic)",
  [0x2202] = "Delete TX flow",
  [0x2204] = "Read SDP / TX flow labels",
  [0x2320] = "Query transmit availability",
  [0x2400] = "Query TX channel status (AES67)",
  [0x2438] = "Reconcile TX channel names (AES67)",
  [0x2600] = "Read AES67 TX flows",
  [0x2601] = "Create AES67 TX flow",
  [0x2602] = "Delete AES67 TX flow",
  [0x3000] = "Read RX channels",
  [0x3001] = "Set RX channel name",
  [0x3004] = "Unknown RX query 0x3004 (device returns 32 B)",
  [0x3010] = "Subscribe RX channel / CMC metering",
  [0x3014] = "Remove subscription",
  [0x3018] = "Unknown RX command 0x3018",
  [0x301c] = "Unknown RX command 0x301c",
  [0x3200] = "Query receiver flows",
  [0x3201] = "Receive a channel of an AES67 stream (external RX subscription)",
  [0x3202] = "Unknown AES67 RX command 0x3202",
  [0x3210] = "Unknown AES67 RX command 0x3210",
  [0x3211] = "Unknown AES67 RX command 0x3211",
  [0x3300] = "Query receiver port ranges",
  [0x3320] = "Query receive availability",
  [0x3400] = "Query RX channel status (AES67)",
  [0x3401] = "Set RX channel name (AES67)",
  [0x3410] = "Prepare / clear RX channel (modern ARC subscription)",
  [0x3600] = "Query AES67 RX flow status",
}

-- settings of commands 0x1100 / 0x1101: code -> { label, kind [, values] }
-- A code with the top bit set carries an offset; the value stands at that
-- offset further back in the packet.
local AES67_MODE = {
  [0] = "the device has no AES67 mode",
  [1] = "off (or not offered)",
  [3] = "on",
}
-- Setting codes. Names confirmed against the netaudio project's
-- DEVICE_SETTINGS_INFO_* and native_audio property identifiers.
local SETTINGS = {
  [0x8020] = { "Sample rate", "hz" },
  [0x8021] = { "Clock domain (PTPv1 subdomain, 16-byte name e.g. _DFLT)", "bytes" },
  [0x8060] = { "AES67 multicast prefix", "prefix" },
  [0x0063] = { "AES67 mode", "enum", AES67_MODE },
  [0x0222] = { "AES67 RTP port ?", "dec" },
  [0x8204] = { "Default latency (TX flow latency)", "ns" },
  [0x8205] = { "Configured / unicast latency", "ns" },
  [0x8301] = { "Active / receive latency", "ns" },
  [0x8302] = { "Largest latency the device can do", "ns" },
  [0x8304] = { "Pre-3 compatibility", "dec" },
  [0x8306] = { "Smallest latency the device can do", "ns" },
  [0x8321] = { "AES67 receive latency (2 ms unless changed; written with 0x1101)", "ns" },
}

local RX_STATUS = {
  [0x0000] = "none",
  [0x0100] = "stream assigned, no audio",
  [0x0101] = "stream assigned, audio arrives",
}
local SUB_STATUS = {
  [0] = "none",
  [9] = "connected (unicast)",
  [10] = "connected",
  [14] = "no audio",
  [15] = "error",
}

local f = arc.fields
f.variant = ProtoField.uint16("dante_arc.variant", "Command family", base.HEX, VARIANTS)
f.length = ProtoField.uint16("dante_arc.length", "Length", base.DEC)
f.txid = ProtoField.uint16("dante_arc.txid", "Transaction number", base.HEX)
f.opcode = ProtoField.uint16("dante_arc.opcode", "Command", base.HEX, OPCODES)
f.status = ProtoField.uint16("dante_arc.status", "Status", base.HEX, STATUS)
f.refused = ProtoField.bool("dante_arc.refused", "Refused by the device")
f.undecoded = ProtoField.bytes("dante_arc.undecoded", "Not decoded")
f.count = ProtoField.uint16("dante_arc.count", "Count", base.DEC)
f.set_code = ProtoField.uint16("dante_arc.setting.code", "Setting code", base.HEX)
f.set_value = ProtoField.uint16("dante_arc.setting.value", "Value / offset", base.HEX)
f.set_data = ProtoField.bytes("dante_arc.setting.data", "Value")
f.aes67_mode = ProtoField.uint16("dante_arc.aes67_mode", "AES67 mode", base.DEC, AES67_MODE)
f.prefix = ProtoField.ipv4("dante_arc.aes67_prefix", "AES67 multicast range")
f.samplerate = ProtoField.uint32("dante_arc.samplerate", "Sample rate", base.DEC)
f.latency = ProtoField.uint32("dante_arc.latency_ns", "Nanoseconds", base.DEC)
f.flow_id = ProtoField.uint32("dante_arc.flow_id", "Flow number", base.DEC)
f.flow_cap = ProtoField.uint8("dante_arc.flow_capacity", "AES67 TX flows the device has room for", base.DEC)
f.flow_used = ProtoField.uint8("dante_arc.flows_in_use", "AES67 TX flows in use", base.DEC)
f.ch_count = ProtoField.uint16("dante_arc.channel_count", "Number of channels", base.DEC)
f.tx_ch = ProtoField.uint16("dante_arc.tx_channel", "TX channel of the device", base.DEC)
f.rx_ch = ProtoField.uint16("dante_arc.rx_channel", "RX channel of the device", base.DEC)
f.stream_chs = ProtoField.uint16("dante_arc.stream_channels", "Channels in the stream", base.DEC)
f.stream_ch = ProtoField.uint8("dante_arc.stream_channel", "Channel taken from the stream", base.DEC)
f.port = ProtoField.uint16("dante_arc.rtp_port", "RTP port", base.DEC)
f.mcast = ProtoField.ipv4("dante_arc.multicast", "Multicast address")
f.source = ProtoField.ipv4("dante_arc.source", "Sender of the stream")
f.session = ProtoField.uint32("dante_arc.session", "SDP session number", base.DEC)
f.tx_count = ProtoField.uint16("dante_arc.tx_count", "TX channels", base.DEC)
f.rx_count = ProtoField.uint16("dante_arc.rx_count", "RX channels", base.DEC)
f.name = ProtoField.string("dante_arc.name", "Name")
f.sdp = ProtoField.string("dante_arc.sdp", "SDP")
f.rx_status = ProtoField.uint16("dante_arc.rx_status", "Receiver status", base.HEX, RX_STATUS)
f.sub_status = ProtoField.uint16("dante_arc.subscription_status", "Subscription status", base.DEC, SUB_STATUS)
f.udp_port = ProtoField.uint16("dante_arc.value_port", "Value (reads like a UDP port ?)", base.DEC)

local function prefix_text(tvb, o)
  return string.format("239.%d.x.x", u8(tvb, o + 1))
end

-- (code, value) list of 0x1100 answers and 0x1101 writes. Returns facts for
-- the Info column.
local function settings_list(tvb, tree, first, count)
  local len = tvb:len()
  local data_start = first + 4 * count
  local entries, offsets, facts = {}, {}, {}
  for i = 0, count - 1 do
    local o = first + 4 * i
    if not has(tvb, o, 4) then break end
    local code, val = u16(tvb, o), u16(tvb, o + 2)
    entries[#entries + 1] = { o = o, code = code, val = val }
    if code >= 0x8000 and val >= data_start and val < len then
      offsets[#offsets + 1] = val
    end
  end
  table.sort(offsets)
  local function size_at(off)
    for _, x in ipairs(offsets) do
      if x > off then return x - off end
    end
    return len - off
  end

  for _, e in ipairs(entries) do
    local known = SETTINGS[e.code]
    local label = known and known[1] or ("Setting " .. hex16(e.code))
    local kind = known and known[2] or nil
    local text
    local it = tree:add(tvb(e.o, 4), "")
    if e.code == 0 then
      text = "Not known to this device: setting " .. hex16(e.val)
      it:add(f.set_code, tvb(e.o + 2, 2))
    elseif e.code >= 0x8000 then
      it:add(f.set_code, tvb(e.o, 2))
      it:add(f.set_value, tvb(e.o + 2, 2)):append_text(" (the value stands at this offset)")
      if e.val >= data_start and e.val < len then
        local size = size_at(e.val)
        local r = tvb(e.val, size)
        if kind == "hz" and size >= 4 then
          it:add(f.samplerate, tvb(e.val, 4))
          facts.rate = u32(tvb, e.val)
          text = string.format("%s: %d Hz", label, facts.rate)
        elseif kind == "prefix" and size >= 4 then
          it:add(f.prefix, tvb(e.val, 4))
          facts.prefix = prefix_text(tvb, e.val)
          text = string.format("%s: %s", label, facts.prefix)
        elseif kind == "ns" and size >= 4 then
          it:add(f.latency, tvb(e.val, 4))
          text = string.format("%s: %s", label, ms(u32(tvb, e.val)))
        else
          it:add(f.set_data, r)
          text = string.format("%s: %s", label, tostring(r:bytes()))
        end
      else
        text = label .. ": no value"
      end
    else
      it:add(f.set_code, tvb(e.o, 2))
      if kind == "enum" then
        it:add(f.aes67_mode, tvb(e.o + 2, 2))
        facts.aes67 = e.val
        text = string.format("%s: %s (%d)", label, known[3][e.val] or "?", e.val)
      else
        it:add(f.set_value, tvb(e.o + 2, 2))
        text = string.format("%s: %d (%s)", label, e.val, hex16(e.val))
        if e.code == 0x0222 then facts.port = e.val end
      end
    end
    it:set_text(text)
  end
  return facts
end

local function facts_text(facts)
  local parts = {}
  if facts.aes67 ~= nil then
    parts[#parts + 1] = "AES67 " .. (AES67_MODE[facts.aes67] or ("mode " .. facts.aes67))
  end
  if facts.prefix then parts[#parts + 1] = "range " .. facts.prefix end
  if facts.port and facts.port ~= 0 then parts[#parts + 1] = "RTP port " .. facts.port end
  if facts.rate and facts.rate ~= 0 then parts[#parts + 1] = facts.rate .. " Hz" end
  return table.concat(parts, ", ")
end

-- per command: function(tvb, tree, is_reply) -> text for the Info column
local DETAIL = {}

DETAIL[0x1000] = function(tvb, tree, reply)
  if reply and has(tvb, 12, 4) then
    tree:add(f.tx_count, tvb(12, 2))
    tree:add(f.rx_count, tvb(14, 2))
    return string.format("%d TX, %d RX channels", u16(tvb, 12), u16(tvb, 14))
  end
end

local function name_at_10(tvb, tree)
  if has(tvb, 10, 1) then
    local r, text = cstring(tvb, 10)
    if r then
      tree:add(f.name, r)
      return "\"" .. text .. "\""
    end
  end
end
DETAIL[0x1001] = function(tvb, tree, reply) if not reply then return name_at_10(tvb, tree) end end
DETAIL[0x1002] = function(tvb, tree, reply) if reply then return name_at_10(tvb, tree) end end

DETAIL[0x1100] = function(tvb, tree, reply)
  if reply then
    if not has(tvb, 12, 4) then return end
    local count = u8(tvb, 10)
    tree:add(tvb(10, 1), string.format("Number of settings: %d", count))
    local facts = settings_list(tvb, tree:add(tvb(12, math.min(4 * count, tvb:len() - 12)), "Settings"), 12, count)
    return facts_text(facts)
  end
  if has(tvb, 12, 2) then
    local count = u16(tvb, 10)
    tree:add(f.count, tvb(10, 2)):append_text(" settings asked for")
    local sub = tree:add(tvb(12, tvb:len() - 12), "Settings asked for")
    for i = 0, count - 1 do
      local o = 12 + 2 * i
      if not has(tvb, o, 2) then break end
      local code = u16(tvb, o)
      local known = SETTINGS[code]
      sub:add(f.set_code, tvb(o, 2)):append_text(known and (" — " .. known[1]) or "")
    end
    return string.format("%d settings", count)
  end
  return "all settings"
end

DETAIL[0x1101] = function(tvb, tree, reply)
  if not has(tvb, 12, 4) then return end
  local count = u8(tvb, 10)
  local facts = settings_list(tvb, tree:add(tvb(12, tvb:len() - 12), "Settings"), 12, count)
  return facts_text(facts)
end

DETAIL[0x2201] = function(tvb, tree, reply)
  if reply or not has(tvb, 64, 4) then return end
  tree:add(f.flow_id, tvb(16, 2))
  tree:add(f.ch_count, tvb(30, 2))
  local n = u16(tvb, 30)
  local chans = {}
  for i = 0, math.min(n, 2) - 1 do
    tree:add(f.tx_ch, tvb(34 + 2 * i, 2))
    chans[#chans + 1] = tostring(u16(tvb, 34 + 2 * i))
  end
  tree:add(f.port, tvb(62, 2))
  tree:add(f.mcast, tvb(64, 4))
  return string.format("flow %d: TX channel %s -> %s:%d", u16(tvb, 16),
    table.concat(chans, "+"), tostring(tvb(64, 4):ipv4()), u16(tvb, 62))
end

DETAIL[0x2202] = function(tvb, tree, reply)
  if reply or not has(tvb, 12, 4) then return end
  tree:add(f.flow_id, tvb(12, 4))
  return string.format("flow %d", u32(tvb, 12))
end

DETAIL[0x2204] = function(tvb, tree, reply)
  if not reply then
    if has(tvb, 12, 4) then
      tree:add(f.flow_id, tvb(12, 4))
      return string.format("flow %d", u32(tvb, 12))
    end
    return
  end
  local len = tvb:len()
  for o = 10, len - 3 do
    if u8(tvb, o) == 0x76 and u8(tvb, o + 1) == 0x3d and u8(tvb, o + 2) == 0x30 then
      local r, text = cstring(tvb, o)
      tree:add(f.sdp, r)
      local session = text:match("s=([^\r\n]*)")
      local addr = text:match("c=IN IP4 ([%d%.]+)")
      return string.format("\"%s\" -> %s", session or "?", addr or "?")
    end
  end
  return "no flow there"
end

DETAIL[0x2600] = function(tvb, tree, reply)
  if reply and has(tvb, 16, 2) then
    tree:add(f.flow_cap, tvb(16, 1))
    tree:add(f.flow_used, tvb(17, 1))
    return string.format("%d of %d flows in use", u8(tvb, 17), u8(tvb, 16))
  end
end

DETAIL[0x2601] = function(tvb, tree, reply)
  if reply or not has(tvb, 94, 2) then return end
  tree:add(f.flow_id, tvb(28, 2))
  tree:add(f.ch_count, tvb(94, 2))
  local n = u16(tvb, 94)
  local chans = {}
  for i = 0, n - 1 do
    local o = 96 + 2 * i
    if not has(tvb, o, 2) then break end
    tree:add(f.tx_ch, tvb(o, 2))
    chans[#chans + 1] = tostring(u16(tvb, o))
  end
  local addr = u16(tvb, 88)
  local target = "?"
  if has(tvb, addr, 8) then
    tree:add(tvb(88, 2), string.format("Address block starts at offset %d", addr))
    tree:add(f.port, tvb(addr + 2, 2))
    tree:add(f.mcast, tvb(addr + 4, 4))
    target = string.format("%s:%d", tostring(tvb(addr + 4, 4):ipv4()), u16(tvb, addr + 2))
  end
  return string.format("flow %d: TX channel %s -> %s", u16(tvb, 28), table.concat(chans, "+"), target)
end

DETAIL[0x3000] = function(tvb, tree, reply)
  if not reply then
    if has(tvb, 12, 2) then
      tree:add(f.rx_ch, tvb(12, 2)):append_text(" (first channel of the page)")
      return string.format("from channel %d", u16(tvb, 12))
    end
    return
  end
  if not has(tvb, 12, 20) then return end
  local stop = u16(tvb, 16)
  if stop < 32 or stop > tvb:len() then return end
  local n = 0
  for rec = 12, stop - 20, 20 do
    local number = u16(tvb, rec)
    if number ~= 0 then
      n = n + 1
      local it = tree:add(tvb(rec, 20), "")
      it:add(f.rx_ch, tvb(rec, 2))
      local _, rxname = cstring(tvb, u16(tvb, rec + 10), 64)
      local _, txch = cstring(tvb, u16(tvb, rec + 6), 64)
      local _, txdev = cstring(tvb, u16(tvb, rec + 8), 64)
      it:add(f.rx_status, tvb(rec + 12, 2))
      it:add(f.sub_status, tvb(rec + 14, 2))
      local from = (txch ~= "" or txdev ~= "") and string.format(" <- %s@%s", txch, txdev) or ""
      it:set_text(string.format("RX channel %d \"%s\"%s: %s", number, rxname, from,
        SUB_STATUS[u16(tvb, rec + 14)] or ("status " .. u16(tvb, rec + 14))))
    end
  end
  return string.format("%d channels", n)
end

DETAIL[0x3014] = function(tvb, tree, reply)
  if reply or not has(tvb, 14, 2) then return end
  tree:add(f.rx_ch, tvb(14, 2))
  return string.format("RX channel %d", u16(tvb, 14))
end

DETAIL[0x3201] = function(tvb, tree, reply)
  if reply or not has(tvb, 108, 4) then return end
  tree:add(f.stream_chs, tvb(52, 2))
  tree:add(f.source, tvb(68, 4))
  tree:add(f.session, tvb(76, 4))
  tree:add(f.rx_ch, tvb(96, 2))
  tree:add(f.stream_ch, tvb(102, 1))
  tree:add(f.port, tvb(106, 2))
  tree:add(f.mcast, tvb(108, 4))
  return string.format("channel %d of the %d-channel stream %s:%d -> RX channel %d",
    u8(tvb, 102), u16(tvb, 52), tostring(tvb(108, 4):ipv4()), u16(tvb, 106), u16(tvb, 96))
end

DETAIL[0x3300] = function(tvb, tree, reply)
  if not reply then return end
  local vals = {}
  for o = 10, tvb:len() - 2, 2 do
    tree:add(f.udp_port, tvb(o, 2))
    vals[#vals + 1] = tostring(u16(tvb, o))
  end
  if #vals > 0 then return table.concat(vals, ", ") .. " (UDP ports ?)" end
end

DETAIL[0x3410] = function(tvb, tree, reply)
  if reply or not has(tvb, 20, 2) then return end
  tree:add(f.rx_ch, tvb(20, 2))
  return string.format("RX channel %d", u16(tvb, 20))
end

local function is_arc(tvb)
  if tvb:len() < 10 then return false end
  if not VARIANTS[u16(tvb, 0)] then return false end
  return u16(tvb, 2) == tvb:len()
end

function arc.dissector(tvb, pinfo, tree)
  if not is_arc(tvb) then return 0 end
  pinfo.cols.protocol = "Dante"
  local opcode, status = u16(tvb, 6), u16(tvb, 8)
  local reply = status ~= 0
  local name = OPCODES[opcode] or string.format("Unknown command %s", hex16(opcode))

  local t = tree:add(arc, tvb(), "Dante device control (ARC), " .. (reply and "reply: " or "") .. name)
  t:add(f.variant, tvb(0, 2))
  t:add(f.length, tvb(2, 2))
  t:add(f.txid, tvb(4, 2)):append_text(" (the reply repeats it)")
  t:add(f.opcode, tvb(6, 2))
  local st = t:add(f.status, tvb(8, 2))
  local refused = reply and status ~= 1
  if refused then
    t:add(f.refused, tvb(8, 2), true)
    if not STATUS[status] then st:append_text(" (error)") end
  end

  local detail
  if not refused and DETAIL[opcode] then
    detail = DETAIL[opcode](tvb, t, reply)
  end
  if tvb:len() > 10 then
    t:add(f.undecoded, tvb(10)):set_text(string.format(
      "Whole body, %d bytes (fields above are picked out of it)", tvb:len() - 10))
  end

  local info
  if refused then
    info = string.format("Refused: %s (%s)", name, STATUS[status] and "device does not take this command" or ("error " .. hex16(status)))
  elseif reply then
    info = "OK: " .. name
  else
    info = name
  end
  if detail and detail ~= "" then info = info .. " — " .. detail end
  pinfo.cols.info = info
  return tvb:len()
end

-- ---------------------------------------------------------------------------
-- ConMon (UDP 8700 settings, 8702 status, 8708 heartbeat)
-- ---------------------------------------------------------------------------
local CM_KIND = { [0xffff] = "message", [0xfffe] = "heartbeat" }
local CM_TYPE = {
  [0x0020] = "Clock status",
  [0x0021] = "Clock settings",
  [0x0077] = "Clear configuration",
  [0x0090] = "Reboot / factory reset",
  [0x00c0] = "Manufacturer and model",
  [0x00c1] = "Ask for manufacturer and model",
  [0x1006] = "AES67 mode",
  [0x1007] = "AES67 mode status",
  [0x1009] = "AES67 clock inventory (read-only list of clock IDs)",
  [0x100a] = "Gain",
}
local CLOCK_STATE = { [0] = "none", [1] = "listening", [2] = "leader on its own", [3] = "following" }
local SERVO = { [2] = "synchronising", [3] = "locked", [6] = "not running" }
local PORT_STATE = {
  [1] = "Initializing", [2] = "Faulty", [3] = "Disabled", [4] = "Listening", [5] = "Pre-leader",
  [6] = "Leader", [7] = "Passive", [8] = "Uncalibrated", [9] = "Follower",
}
local ONOFF = { [0] = "off", [1] = "on" }

local g = cm.fields
g.kind = ProtoField.uint16("dante_cm.kind", "Kind", base.HEX, CM_KIND)
g.length = ProtoField.uint16("dante_cm.length", "Length", base.DEC)
g.seq = ProtoField.uint16("dante_cm.seq", "Sequence number", base.HEX)
g.word6 = ProtoField.uint16("dante_cm.word6", "Not decoded", base.HEX)
g.mac = ProtoField.ether("dante_cm.mac", "MAC address of the sender")
g.vendor = ProtoField.string("dante_cm.vendor", "Marker")
g.class = ProtoField.uint16("dante_cm.class", "Message class", base.HEX)
g.type = ProtoField.uint16("dante_cm.type", "Message type", base.HEX, CM_TYPE)
g.undecoded = ProtoField.bytes("dante_cm.undecoded", "Not decoded")
g.set_flag = ProtoField.uint16("dante_cm.write", "Write a value", base.DEC, { [0] = "no (question only)", [1] = "yes" })
g.aes67 = ProtoField.uint16("dante_cm.aes67", "AES67 mode", base.DEC, ONOFF)
g.aes67_state = ProtoField.uint8("dante_cm.aes67_state", "AES67 state", base.HEX)
g.aes67_running = ProtoField.bool("dante_cm.aes67_running", "AES67 running now", 8, nil, 0x01)
g.aes67_configured = ProtoField.bool("dante_cm.aes67_configured", "AES67 switched on in the settings", 8, nil, 0x02)
g.clock_state = ProtoField.uint16("dante_cm.clock_state", "Clock state", base.DEC, CLOCK_STATE)
g.servo = ProtoField.uint16("dante_cm.servo", "Clock servo", base.DEC, SERVO)
g.preferred = ProtoField.uint8("dante_cm.preferred_leader", "Preferred leader", base.DEC)
g.port_state = ProtoField.uint16("dante_cm.ptp_port_state", "PTP port state", base.DEC, PORT_STATE)
g.domain = ProtoField.uint8("dante_cm.ptp_domain", "PTP domain number", base.DEC)
g.maker = ProtoField.string("dante_cm.manufacturer", "Manufacturer")
g.model = ProtoField.string("dante_cm.model", "Model")
g.tx_count = ProtoField.uint16("dante_cm.tx_count", "TX channels", base.DEC)
g.rx_count = ProtoField.uint16("dante_cm.rx_count", "RX channels", base.DEC)
g.levels = ProtoField.bytes("dante_cm.levels", "Levels (one byte per channel, fe = silence)")

local CHANGE = {
  [0x0102] = "RX subscription", [0x0105] = "RX subscription",
  [0x0104] = "TX flow", [0x010c] = "TX flow", [0x010d] = "TX flow",
}

local function is_cm(tvb)
  if tvb:len() < 28 then return false end
  if not CM_KIND[u16(tvb, 0)] then return false end
  return tvb(16, 8):string() == "Audinate"
end

function cm.dissector(tvb, pinfo, tree)
  if not is_cm(tvb) then return 0 end
  pinfo.cols.protocol = "Dante"
  local len = tvb:len()
  local kind, class, mtype = u16(tvb, 0), u16(tvb, 24), u16(tvb, 26)
  local t = tree:add(cm, tvb(), "Dante settings and status (ConMon)")
  t:add(g.kind, tvb(0, 2))
  t:add(g.length, tvb(2, 2))
  t:add(g.seq, tvb(4, 2))
  t:add(g.word6, tvb(6, 2))
  t:add(g.mac, tvb(8, 6))
  t:add(g.word6, tvb(14, 2))
  t:add(g.vendor, tvb(16, 8))
  t:add(g.class, tvb(24, 2))

  local info
  local rest = 28
  if kind == 0xfffe then
    info = "Heartbeat"
  elseif class == 0x0300 and has(tvb, 26, 4) then
    t:add(g.tx_count, tvb(26, 2))
    t:add(g.rx_count, tvb(28, 2))
    if len > 30 then t:add(g.levels, tvb(30)) end
    rest = len
    info = string.format("Levels of %d TX and %d RX channels", u16(tvb, 26), u16(tvb, 28))
  else
    local ti = t:add(g.type, tvb(26, 2))
    local tname = CM_TYPE[mtype]
    if mtype == 0x1006 and has(tvb, 32, 4) then
      t:add(g.set_flag, tvb(32, 2))
      if u16(tvb, 32) == 1 then
        t:add(g.aes67, tvb(34, 2))
        local on = u16(tvb, 34) ~= 0
        info = "Switch AES67 mode " .. (on and "ON" or "OFF") .. " (takes effect after the device restarts)"
        rest = 36
      else
        info = "Ask for the AES67 mode"
      end
    elseif mtype == 0x1007 and has(tvb, 0x21, 1) then
      local s = t:add(g.aes67_state, tvb(0x21, 1))
      s:add(g.aes67_running, tvb(0x21, 1))
      s:add(g.aes67_configured, tvb(0x21, 1))
      local v = u8(tvb, 0x21)
      info = string.format("AES67 mode status: %s, %s",
        hasbit(v, 2) and "switched on" or "switched off",
        hasbit(v, 1) and "running" or "not running")
    elseif mtype == 0x0090 then
      info = "Restart the device"
    elseif mtype == 0x0021 then
      info = "Clock settings / ask for the clock status"
    elseif mtype == 0x0020 and has(tvb, 0x48, 2) then
      t:add(g.clock_state, tvb(0x20, 2))
      t:add(g.servo, tvb(0x22, 2))
      t:add(g.preferred, tvb(0x26, 1))
      t:add(g.port_state, tvb(0x48, 2))
      if has(tvb, 0x55, 1) then t:add(g.domain, tvb(0x55, 1)) end
      info = string.format("Clock status: %s, %s",
        CLOCK_STATE[u16(tvb, 0x20)] or "?", SERVO[u16(tvb, 0x22)] or "?")
    elseif mtype == 0x00c0 and has(tvb, 0xcc, 128) then
      local r1, maker = cstring(tvb, 0x4c, 128)
      local r2, model = cstring(tvb, 0xcc, 128)
      if r1 then t:add(g.maker, r1) end
      if r2 then t:add(g.model, r2) end
      info = string.format("Manufacturer and model: %s, %s", maker, model)
    elseif mtype >= 0x0100 and mtype <= 0x01fd then
      ti:append_text(" (something in the configuration changed)")
      info = "Configuration changed" .. (CHANGE[mtype] and (": " .. CHANGE[mtype]) or "")
    elseif tname then
      info = tname
    else
      info = string.format("Status message, type %s (not decoded)", hex16(mtype))
    end
  end
  if rest < len then t:add(g.undecoded, tvb(rest)) end
  pinfo.cols.info = info
  return len
end

-- ---------------------------------------------------------------------------
-- registration: the usual ports, plus a check of the content for traffic on
-- other ports (replies sent by unicast to a controller, devices with their
-- control port elsewhere)
-- ---------------------------------------------------------------------------
local udp = DissectorTable.get("udp.port")
udp:add(4440, arc)
for _, p in ipairs({ 8700, 8702, 8708 }) do udp:add(p, cm) end

arc:register_heuristic("udp", function(tvb, pinfo, tree)
  if not is_arc(tvb) then return false end
  arc.dissector(tvb, pinfo, tree)
  return true
end)
cm:register_heuristic("udp", function(tvb, pinfo, tree)
  if not is_cm(tvb) then return false end
  cm.dissector(tvb, pinfo, tree)
  return true
end)
