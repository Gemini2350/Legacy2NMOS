# The UI API

The web UI (`legacy2nmos/ui/`: `index.html`, `app.js`, `style.css`) is static
files. It is not rendered or filled in by the backend; it reaches the gateway
through the JSON routes below and through nothing else. Controllers and the
registry use the NMOS APIs under `/x-nmos` instead, which the UI never calls.

| Part | Paths | Module |
| --- | --- | --- |
| Frontend (static files) | `/`, `/ui/...`, icons | `legacy2nmos/http_ui.py` |
| UI API (this document) | `/api/...` | `legacy2nmos/http_api.py`, `legacy2nmos/ui_state.py` |
| NMOS APIs, transport files | `/x-nmos/...`, `/x-manifest/...` | `legacy2nmos/http_nmos.py` |

`legacy2nmos/httpd.py` only hands a request to the part it belongs to.

`tests/test_ui_api.py` keeps three things the same: the routes the backend
answers (`http_api.ROUTES`), the routes `app.js` calls, and the table here. A
route added in one place and not the others fails there.

## Conventions

- Bodies are JSON in both directions (`GET /api/sdp/{hash}` answers `application/sdp`).
- A write answers `{"ok": true}`; where the engine gives a reason, also
  `"message"`. A request the gateway refuses answers 400 (or 404 / 409) with
  `{"ok": false, "message": ...}` or `{"error": ...}`.
- An unknown path answers 404 `{"error": "not found"}`.
- The UI API is same-origin only (no CORS headers); the NMOS APIs carry them.

## Routes

| Route | What it does |
| --- | --- |
| `GET /api/state` | Everything the UI shows (see ui_state) |
| `GET /api/config` | The settings |
| `GET /api/levels` | Audio levels of the Dante devices, in dBFS |
| `POST /api/config` | Write settings (CONFIG_KEYS), restart the engine |
| `GET /api/discover` | Look for registries by DNS-SD (?domain=) |
| `POST /api/start` | Start the engine |
| `POST /api/stop` | Stop the engine |
| `POST /api/sdp` | Add a stream from a pasted SDP |
| `GET /api/sdp/{hash}` | The SDP of a stream |
| `POST /api/stream/{hash}/name` | Rename a stream (its NMOS sender) |
| `POST /api/stream/{hash}/channels` | Choose the device's TX channels a Dante flow carries (`tx_channels`, one per stream channel) — the flow is created again on the device |
| `DELETE /api/stream/{hash}` | Remove a stream |
| `POST /api/receivers` | Make a receiver on a Dante device |
| `POST /api/virtual` | Make a virtual device out of receivers on several devices |
| `POST /api/receiver/{id}/name` | Rename a receiver |
| `POST /api/notes/{kind}/{id}` | Set the description and tags of a device, sender or receiver |
| `POST /api/receiver/{id}/channels` | Choose the stream channel for each Dante channel |
| `DELETE /api/receiver/{id}` | Remove a receiver |
| `POST /api/devices/refresh` | Ask one Dante device again (ip), or scan all |
| `POST /api/devices/manual` | Add a Dante device by address |
| `DELETE /api/devices/manual/{ip}` | Remove a device added by address |
| `DELETE /api/devices/{ip}` | Forget an offline device and its receivers |
| `POST /api/devices/latency` | Set a device's AES67 receive latency |
| `POST /api/devices/ptpv1` | Switch a device's PTPv1 clock on or off |
| `POST /api/devices/identify` | Flash a device's identify LED |
| `POST /api/devices/level` | Analog level of an AVIO analog adapter: `{ip, channel, level}` with level 1–5 sets it; `{ip}` alone asks the device, whose answer shows in the next state |
| `POST /api/devices/preamp` | Neutrik NA2 preamp: `{ip, address}` sets where it is controlled (host name or IP; the port is always 49280); `{ip, channel, gain}` (dB, 0–67), `{ip, channel, highpass}`, `{ip, channel, pad}`, `{ip, channel, phantom}` (+48 V) or `{ip, channel, line}` (true = LINE, false = MIC) sets an input; `{ip, channel, mute}` or `{ip, channel, level}` (0–255) sets an output |
| `POST /api/devices/aes67` | Switch a device's AES67 mode on or off |
| `POST /api/devices/reboot` | Reboot a device |
| `POST /api/devices/rename` | Rename a device |
| `POST /api/devices/tx` | Create an AES67 TX flow on a device |
| `GET /api/lawo/browse` | Browse a Lawo device's Ember+ tree |
| `POST /api/lawo/device` | Add a Lawo device |
| `POST /api/lawo/sender` | `{host, port, name, source, first, channels, multicast, rtp_port}`: make a sender on a Lawo device and register it as an NMOS sender |
| `POST /api/lawo/receiver` | `{host, port, name, output, first, channels}`: make a receiver on a Lawo device that plays on `channels` physical outputs of `output` from output `first`, and register it as an NMOS receiver. `DELETE /api/receiver/{id}` removes it on the device |
| `POST /api/lawo/set` | Set an Ember+ parameter |
| `GET /api/lawo/preamp` | `?host=&port=`: the preamp settings of the device's inputs as it has them now: `{inputs: [{channel, line, mic_gain, line_gain, pad, phantom, overload, lowcut, effective}], mic_gain: [min, max], line_gain: [min, max], lowcut_options}` (gains in dB) |
| `POST /api/lawo/preamp` | `{host, port, channel, what, value}` with `what` one of `mic_gain`, `line_gain`, `line`, `pad`, `phantom`, `lowcut`: set it, answer as the GET |
| `DELETE /api/lawo/device/{host}/{port}` | Remove a Lawo device |
| `POST /api/cymatic/device` | Add a Cymatic / Archwave device |
| `POST /api/cymatic/ttl` | Set the multicast TTL on a Cymatic device |
| `POST /api/cymatic/group` | How many output channels make one receiver |
| `DELETE /api/cymatic/device/{host}` | Remove a Cymatic / Archwave device |

### Settings (`POST /api/config`)

Only these keys are written; anything else in the body is ignored:
`registrar`, `auto_registrar`, `dns_sd_domain`, `interface_ip`, `sap_group`, `sap_port`, `stream_timeout`, `http_port`, `device_scan_interval`, `registry_recheck_interval`, `sap_enabled`, `dante_enabled`, `lawo_enabled`, `cymatic_enabled`, `auto_rx`, `auto_tx`, `auto_aes67`, `disable_ptpv1`, and `default_aes67_latency_us` (0 = off, at most 4 000 000).

`GET /api/config` returns all settings except `manual_sdps` and `receivers`.

## State (`GET /api/state`)

One document with everything the page shows; the page asks for it again and
again. It is put together in `legacy2nmos/ui_state.py`, which only reads from
the engine. A field the UI needs is added there, not in the engine.

Top level:

| Field | Content |
| --- | --- |
| `version` | Version of the gateway |
| `running` | The engine is started |
| `sap_enabled`, `dante_enabled`, `lawo_enabled`, `cymatic_enabled` | Which tabs are on |
| `registry_ok`, `registry_error` | State of the registration |
| `registrar`, `registrar_source`, `registrar_domain`, `auto_registrar` | The registry in use and how it was found (`manual`, `discovered`, `none`) |
| `search_domains`, `search_domain_source` | DNS-SD search domains (`settings` or `system`) |
| `sap_packets` | SAP packets received |
| `streams` | The streams (NMOS senders); each without its SDP, with `signal` and `tx_channels` (the TX channels of its Dante device it carries, `null` when they cannot be chosen) |
| `dante` | The Dante tab, see below |
| `lawo`, `cymatic` | `{"devices": [...]}` of the Lawo and Cymatic tabs. A Lawo device carries `online`, `error`, `identity`, `interfaces`, `sources` and `outputs` (name, channels), `senders` and `receivers` as read from the device. Its senders are also in `streams`, with `origin` `lawo` and `lawo` = `{host, port, interface, stream, sender}`. A receiver carries `interface`, `stream`, `label`, `channels`, `status` and `error` (the device's), `outputs` (the physical outputs it plays on, e.g. `line0/1`), and as an NMOS receiver `nmos_id`, `active`, `source`, `sender_name`, `sender_device`, `stream_health`, `last_ack`, `description`, `tags`, `device_tags`. Lawo receivers are not in `dante.receivers`. A Cymatic device carries `online`, `error`, `name`, `manufacturer`, `model`, `version`, `ptp`, `delay` (`samples`, `us_per_sample`, `min`, `max`), `rx_group` (output channels per receiver), `senders` (index, name, multicast, enabled, ttl, status), `outputs` (its output channels) and `receivers` (`nmos_id`, `label`, `first`, `channels`, `active`, `source`, `sender_name`, `sender_device`, `stream_health`, `last_ack`, `description`, `tags`, `device_tags`); its senders are also in `streams` with `origin` `cymatic` |
| `log` | The log lines |

`dante`:

| Field | Content |
| --- | --- |
| `devices` | The Dante devices as scanned (all fields of `DanteDevice`), plus `mac`, `tx_suggest` (a free multicast address for the next TX flow) and `aes67_reboot` |
| `receivers` | The receivers, see below |
| `devices_updated` | Time of the last scan |
| `unanswered` | Devices that announced themselves and cannot be controlled (`ip`, `reason`) |
| `device_names` | Address -> name last reported, for devices that do not answer |
| `offline` | Addresses of devices with receivers or senders here that do not answer |
| `announced` | Address -> seconds since the device announced itself |

A receiver: `nmos_id`, `label`, `dante_device_ip`, `dante_base_channel`,
`channels`, `stream_channels`, `members`, `active`, `source`, `sender_id`, `sender_name`, `sender_device`,
`stream_health`, `rx_status_codes`, `rx_flow_codes`, `signal`, `last_ack`,
`last_activation`, `last_result`, and its notes (`description`, `tags`, `device_tags`).

Notes: every device, stream and receiver carries `description` ("" = the default
text), `tags` (its own user tags, name -> values, without the
`urn:x-nmos:tag:user:` prefix) and `device_tags` (the tags it inherits from its
device and does not replace with one of its own). A device also has `nmos_id`,
the id of its NMOS device — empty while it has neither a sender nor a receiver,
and then it cannot take notes. `POST /api/notes/{kind}/{id}` (`kind` = `devices`,
`senders` or `receivers`, `id` = the NMOS id) takes `{"description": "...",
"tags": {name: [values]}}`; `tags` is the whole set, a tag left out is removed.
This is the store the IS-13 Annotation API writes to.

`stream_channels` has one entry per Dante channel of the receiver: the stream
channel (1 upwards) that channel takes, 0 for none. `POST
/api/receiver/{id}/channels` takes `{"stream_channels": [...]}` in the same
form (`[]` = in order); a connection that is up is made again with it.

A **virtual device** is a receiver with `members`: the ids of ordinary
receivers, on any Dante devices, that it connects together (its
`dante_device_ip` is empty). It is its own NMOS device with this one receiver;
a connection made to it is made to every member, each taking the stream
channels of its own `stream_channels`. `POST /api/virtual` takes `{"label",
"members": [...], "channels"}` (`channels` = channel count of the stream it
takes; by default the highest stream channel a member uses). It is renamed
and removed like any receiver; its members stay.
