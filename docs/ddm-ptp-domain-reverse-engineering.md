# DDM PTP-V2-Domäne — Reverse Engineering & Machbarkeits-Verdikt

Stand: 2026-12-31. Testlab, eigene Geräte (AVIO-USB `192.168.5.8`, Genelec-R
`192.168.5.5`), eigener Dante Domain Manager (DDM-VM `192.168.50.101`).

> **TL;DR / Verdikt**
>
> Eine **Nicht-Null-PTP-V2-Domäne** (SMPTE-Clock, nötig für ST-2110/NMOS-Interop)
> lässt sich auf diesen Dante-Geräten **nur über einen Dante Domain Manager** setzen
> und halten. Sie ist eine **Managed-Policy**, keine persistente Geräte-Einstellung:
> Beim Unenroll stellt sich das Gerät **selbst** auf Domäne 0 zurück. Es gibt
> **keinen** unmanaged-Weg (Dante Controller / ConMon / ARC), eine Nicht-Null-Domäne
> zu setzen — das ist firmware-/produktseitig so gewollt (Audinate gatet SMPTE hinter
> den DDM). Ein DDM-freier „Setter" scheidet damit aus. Der **einzige** gangbare Weg
> wäre, dass Legacy2NMOS das verschlüsselte Managed-Protokoll (DDP) selbst spricht
> (**DDM-Impersonation**, siehe §10) — großer Aufwand, bewusst zurückgestellt.
>
> Dieses Dokument hält alles Nötige fest, falls das später doch angegangen wird.

---

## 1. Ziel und Kontext

Legacy2NMOS soll zur Clock-Interop mit ST-2110/NMOS die **PTP-V2-Domänennummer**
legacy Dante-Module setzen können (z.B. Domäne 127 = SMPTE-Default, statt Dantes
unmanaged-Default 0). In der DDM-UI ist das die *SMPTE-Mode*-Einstellung „PTP V2
Domain Number" (0–127).

Nicht gemeint: die DDM-Admin-Domäne (Verwaltungs-Domäne) und nicht die PTPv1-
Dante-Clock.

## 2. Kernbefund (Verdikt)

| Frage | Ergebnis |
|---|---|
| Domäne setzen ohne DDM (ConMon/ARC, unmanaged)? | **Nein** — firmware-gated, existiert nicht |
| Domäne über DDM setzen? | Ja — via verschlüsseltem DDP-Push `opcode 2006`, Byte `@96` |
| Bleibt die Domäne nach Unenroll? | **Nein** — Gerät revertet selbst auf 0 |
| Sendet der DDM beim Unenroll ein Reset? | **Nein** — kein `2006`/Reset; der Revert ist geräteseitig |
| „Non-clearing unenroll" möglich? | **Nein** — es gibt kein Reset-Kommando zum Unterdrücken |
| DDM-freier Weg | nur **DDM-Impersonation** (DDP selbst sprechen), §10 |

## 3. Warum: SMPTE-Domäne ist DDM-/Managed-only

Audinate-Doku (DDM User Guide 1.8, *AES67 and SMPTE Domains*), wörtlich:

- „**SMPTE is only supported in DDM networks.**"
- „**PTP V2 Domain Number — Can be set to any value between 0 and 127.**" (nur unter
  *SMPTE Parameters* in der DDM-Domain)
- „**AES67 uses a fixed PTP V2 domain number (0).**"
- „SMPTE support requires Dante firmware v4.2.x or above."
- „AES67 is supported in DDM and non-DDM networks." (aber eben mit fester Domäne 0)

Heißt: Nicht-Null-V2-Domäne ⇒ SMPTE-Modus ⇒ ausschließlich DDM. Unmanaged ist die
V2-Domäne fest 0. Das deckt sich 1:1 mit dem beobachteten Geräteverhalten (§7).
Die Firmware *kann* Nicht-Null-Domänen (lief live auf 4, §6), aber nur im
Managed-Zustand.

## 4. Das DDM-Geräteprotokoll (DDP)

Live reverse-engineert per libsodium-Hook (gdb, nicht-haltende Breakpoints +
`FinishBreakpoint`) am laufenden `ddm-device-mgr` auf der DDM-VM. Das Binary ist
nicht-PIE und in `.dynsym` nicht gestrippt, daher Breakpoints auf libsodium-Funktionen
per Name/Adresse möglich.

### 4.1 Transport & Framing
- **UDP 8000**, das **Gerät initiiert** zum DDM (device:ephemeral → DDM:8000).
- Wire-Framing: `1001 | len:2 | f1:2 | f2:2 | body` (8-Byte-Header), `body` verschlüsselt.
- Kleine `len=8`-Pakete = Keepalive/ACK; `len≈296` = verschlüsselte Nutzlast.

### 4.2 Krypto-Stack — **libsodium, kein TLS/OpenSSL**
(OpenSSL/libssl ist im DDM nur für DAPI/Web/Mongo, nicht fürs Geräteprotokoll.)
- Pro-Nachricht-Verschlüsselung: **`crypto_secretbox` (XSalsa20-Poly1305), detached**
  - decrypt `crypto_secretbox_open_detached`, encrypt `crypto_secretbox_detached`
- Session-Key-Lieferung: **`crypto_box` (X25519 + XSalsa20-Poly1305), detached**
- DH: `crypto_scalarmult_curve25519`
- Signatur-Prüfung: `crypto_sign_ed25519_verify_detached` (nur DEVICE→DDM, §5)

Register-Konvention (System-V AMD64), detached:
`encrypt(c, mac, m, mlen, n, k)` = rdi, rsi, rdx, rcx, r8, r9;
`open(m, c, mac, clen, n, k)` = rdi, rsi, rdx, rcx, r8, r9.

### 4.3 Entschlüsseltes Nachrichtenformat
Gemeinsamer 24-Byte-Header, dann `[len:2][opcode:2]...`:
```
@0  0018 0001 1000 TTTT    TTTT = 0308 (periodischer Poll) / 0208 (Config-Write)
@8  0841 ffffffff 0001     ConMon-artige Adressierung
@16 0840 0100 00000000     (bei 0208)
@24 LEN:2  OPCODE:2 0004 … (LEN = mlen-24); Opcode liegt bei Offset 26 im Klartext
```
Opcodes:
- `0308` periodische Polls (ein Feld zykliert 1/5/6 = Selektor/Zähler, **nicht** die Domäne).
- `0208` Config-Writes (DDM→Device): `2002`, `2004`, `2005` (groß, ~1260 B beim
  Connect = Identität/Enroll-Blob), `2006` (Clock/PTP, §6), `2020/2021/2022`.
- Device-Status (DEC, Device→DDM): `2003` (häufigster Poll-Response), `2000`
  (Identität: EUI-64-MAC, Modellname wie „AVIOUSB"/„Genelec-R", IP), `2008`, `2014`, `1a03`.
- Jede `0208`-Nachricht trägt einen inkrementierenden Transaktions-/Seq-Zähler.

## 5. Session-Aufbau & Authentisierung (beidseitig, beim Connect)

- **DEVICE → DDM:** Gerät legt eine **ed25519-Signatur** vor, der DDM verifiziert sie
  (`crypto_sign_verify`, 2× pro Connect). Die signierte 32-Byte-Message **und** die
  Signatur sind **über alle Connects identisch** (kein frischer Challenge) ⇒ die
  Geräte-Auth ist **statisch/replaybar**. Ein Fake-DDM müsste sie nur *verifizieren*
  (bzw. akzeptieren), nicht erzeugen. Die Message ist kein simpler Hash der Pubkeys.
- **DDM → DEVICE:** **keine** ed25519-Signatur. Die DDM-Authentisierung ist **implizit
  über eine statische DH**:
  1. `shared = X25519(S_ddm, devicePub)` — `S_ddm` = statischer DDM-X25519-Privatscalar,
     **konstant über alle Connects** (auch über DDM-Reboot).
  2. `box(session_key)` an `devicePub` → Gerät entschlüsselt mit seinem Cert-Privkey.
  3. Danach läuft die Session mit `secretbox` unter `session_key`.
- Das Gerät vertraut dem DDM-Static-Pubkey, **gepinnt beim Enroll** (Cert-Chain
  `ca.audinate.com`). `S_ddm` liegt nicht im Binary hardcoded und nicht raw unter
  `/var/local/audinate`, `/opt/audinate`, `/var/lib` — vermutlich in der Mongo-DB
  (`/opt/audinate/ddm/db-service`, WiredTiger/komprimiert). Die DDM-Cert-Keys
  (`dapi-auth.key`, `ddm-config.key`) sind **RSA-2048** — also nicht identisch mit `S_ddm`.

> **Sicherheits-/Offenlegungs-Hinweis:** Die DDM-geräteseitigen Cert-/Schlüssel sind in
> jedem DDM-ISO identisch (Chain zu `ca.audinate.com`, gültig 2017–2067). Zusammen mit
> `S_ddm` ergibt das praktisch eine **globale DDM-Impersonation**. Nur am eigenen
> Equipment einsetzen; kandidat für Responsible Disclosure an Audinate. **Keine
> Schlüssel/Session-Keys/Signaturen committen** (siehe §11).

## 6. Der PTP-Domänen-Push — `opcode 2006` (DDM→Device)

Periodischer Push (~alle 5 s im Managed-Mode), `mlen=100`, trägt den Clock-Config-Block.
Bestätigt gegen DDM-UI-Screenshot und zwei Live-Diffs (5→7 und frischer 4er-Push):

- **`@96` = PTP V2 Domain Number** ← BESTÄTIGT (Byte wechselte exakt mit der UI).
- `@94` = Priority 1 (0x80 = 128), `@95` = Priority 2 (0x80 = 128),
  `@97` = Sync Interval (0xfd = −3 signed).
- **Tail-Signatur `@94..97` = `80 80 <domain> fd`** (bei Prio 128/128).
- `@32..33` Zähler/Hash (ändert sich je Push); `@48..` wechselnde Clock-/Grandmaster-ID.
- ASCII-Fragmente des Modellnamens im Block (z.B. „USB").

Klartext-Struktur des 100-Byte-Push (Zähler/IDs durch `··` ersetzt, Domäne = `DD`):
```
0018 0001 1000 0208 0841 ffffffff 0001 0840 0100 0007 0000 004c
2006 0004 0028  004f 0000 ···· 0000 0003 0018 0000 0034 00cc 00ff
"USB" …(clock/grandmaster-dataset, variabel)… 00 1f 80 80 DD fd 0000
```
Mechanismus: Im Managed-Mode **pusht** der DDM die Clock-Config aktiv und wiederholt.
Das Gerät übernimmt die Domäne nur, solange diese Managed-Session besteht.

## 7. Unenroll-Verhalten — Managed-Policy-Test (2026-12-31)

Sauberer End-to-End-Test mit **zwei unabhängigen Messpunkten**: Hook (was der DDM
sendet) + ConMon-Read (was das Gerät wirklich hat, §8).

1. Vorher (managed): `domain=4` **auf der Leitung** gesehen (`2006`-Push, `808004fd @96`).
2. Unenroll (vollständig, via DDM-UI).
3. Nachher (unmanaged, direkt am Gerät gelesen): **`domain=0`**. Das Gerät wird eigener
   Leader (clock-state=2, Grandmaster = eigene Clock-ID).
4. DDM-Traffic während des Unenrolls: `2002/2004/2005/2000/1a03` — **kein `2006`**,
   **kein `808000fd`-Reset**.

**Verdikt:** Die V2-Domäne ist eine **Managed-Policy**, nicht persistent. Das Gerät
stellt sich beim Verlassen des Managed-Zustands **selbst** auf 0. Es gibt kein
Reset-Wire-Kommando, das man unterdrücken könnte → ein „non-clearing unenroll" im
DDM-Sinn ist unmöglich.

## 8. Lesekanal: echte Domäne am *unmanaged* Gerät (ConMon, unicast)

Wichtig fürs Verifizieren, **unabhängig vom DDM**. Nutzt den bereits vorhandenen
Legacy2NMOS-Code:
- **Managed** ⇒ Gerät schließt ARC-Ports (4440/8700/8800), `control_port_state` = `refused`.
- **Unmanaged** ⇒ Ports offen. Dann:
  1. `dante.build_subscription(...)` an **UDP 8800** (Status-Channel abonnieren).
  2. `dante.build_probe_clock(mac)` an **UDP 8700**.
  3. Antwort kommt **unicast** an den Abonnenten (nicht nur Multicast `224.0.0.231:8702`),
     daher **über Routing/Tunnel lesbar**. `dante.parse_clock_status` liefert u.a.
     **`domain` = Byte `@0x55`**, clock-state `@0x20`, Grandmaster `@0x3c`, Port-Liste.
- Fertige Klasse: `legacy2nmos.status.StatusChannel`. Ein eigenständiges Lese-Skript
  (`read_domain.py`) wurde im Scratchpad gebaut und über den Tunnel verifiziert.
- Dies ist **exakt OFFENE PUNKTE #3** aus `CLAUDE.md` (PTP-Status per ConMon Typ 0x0020)
  und ist DDM-unabhängig nutzbar — das sollte produktiv in Legacy2NMOS übernommen werden.

## 9. Weg B (direkter unmanaged Setter) — ausgeschlossen

Idee war: PTP-V2-Domäne direkt per ConMon (Record `0x073a/0021`, Port 8700) auf dem
unmanaged Gerät setzen — analog zu `dante.build_clock_control`/`set_ptp_version`
(die PTPv1/v2 nur **ein-/ausschalten**: mask `@32:34`, value `@34:36`, Bit 0x08/0x10).

Ausgeschlossen, mehrfach belegt:
- Audinate: SMPTE/Nicht-Null-Domäne ist DDM-only, AES67 fest 0 (§3).
- `netaudio` (die Referenz für das ConMon-Clock-Format) hat **keinen** Domain-Setter;
  kein Domänen-Feld im `0x073a`-Record bekannt.
- **Gegenbestätigt aus Audinates eigener Library** (`libedapi.so` im Q-SYS-Core, §14):
  die vollständige `conmon_audinate_clocking_control_*`-API hat **keinen**
  `set_v2_domain_number`-Setter — die V2-Domäne ist dort nur im *Status* lesbar. Die
  einzige Domänen-Schreibfunktion ist DDP-gewrappt (`ddp_domain_write_conmon_set_domain_payload`).
- Firmware-Beleg: Gerät revertet beim Unenroll selbst auf 0 (§7) → kein persistenter
  Nicht-Null-Domänen-Pfad außerhalb des Managed-Modus.
- Es wurden **keine** riskanten Test-Writes gesendet (blinder Write ohne existierendes
  Feld = nur Risiko für die Clock-Sync, keine Erfolgschance).

## 10. Weg A (DDM-Impersonation) — was nötig wäre (zurückgestellt)

Der einzige Weg zu einer Nicht-Null-Domäne ohne echten DDM: Legacy2NMOS spricht das
Managed-DDP selbst. Benötigt:
1. **`S_ddm`** (statischer DDM-X25519-Privatscalar) — live gefangen, konstant; Herkunft
   (persistent/ISO-fest vs. Install-generiert) ist **offen**. Liegt vermutlich in Mongo.
2. **ISO-Cert-Chain** (`dapi-auth`/`ddm-config` → `ca.audinate.com`) für die Enroll-Auth.
3. **Enroll-Bootstrap**: Das Gerät muss zu *uns* connecten. Enroll/Discovery läuft über
   das Gerätenetz (mDNS/Unicast-Announce); ein Fake-DDM müsste daher **im selben
   L2-Segment** wie das Gerät laufen (über den reinen Routing-Tunnel nicht möglich).
4. **Authentifizierter Session-Aufbau**: Geräte-ed25519-Signatur akzeptieren →
   `DH(S_ddm, devicePub)` → `box(session_key)` → `secretbox`-Session.
5. **`2006`** mit Domäne `@96` senden **und die Managed-Session dauerhaft halten**
   (sonst revertet das Gerät, §7).

**Konsequenz/Haken:** Ein managed Gerät schließt ARC 4440/8700/8800. Ein Gerät mit
Nicht-Null-Domäne wäre danach **nur noch über DDP** steuerbar — d.h. RX/TX-Steuerung
**und** Clock-Read müssten für solche Geräte ebenfalls über DDP laufen (deutlich
größerer Scope als nur „Domäne setzen"). Der Lesekanal aus §8 funktioniert dann nicht
mehr (Ports zu).

Alle Bausteine (Bootstrap, Enroll, Auth, Session, `2006`) wurden live mitgeschnitten,
also ist Weg A grundsätzlich baubar — aber aufwändig und mit dem ARC-Konflikt behaftet.

## 11. Sicherheit / Ethik / Nicht-committen

- Nur am **eigenen** Equipment im eigenen Netz. Kein generalisiertes
  DDM-Impersonations-/Massen-Tool.
- **Niemals committen oder teilen:** `S_ddm` (DDM-Privatscalar), Session-Keys, die
  Geräte-ed25519-Signatur, die ISO-Cert-Privkeys. Diese sind in diesem Dokument
  **bewusst weggelassen** — sie liegen nur lokal im Scratchpad.
- Der globale, identische DDM-Schlüssel ist ein Kandidat für **Responsible Disclosure**
  an Audinate.

## 12. Reproduktion & Werkzeuge

- **Lesen (DDM-unabhängig, sofort nutzbar):** `legacy2nmos.status.StatusChannel` +
  `dante.build_probe_clock` + `dante.parse_clock_status` (`domain @0x55`). Funktioniert
  unicast über Routing/Tunnel, solange das Gerät **unmanaged** ist.
- **Managed/Unmanaged erkennen:** `dante.control_port_state(ip, 4440)` → `open`
  (unmanaged) vs. `refused` (managed).
- **Live-Mitschnitt des DDP-Klartexts (nur im Testlab, am eigenen DDM):** gdb-Hook auf
  die libsodium `*_detached`-Funktionen von `ddm-device-mgr`; loggt Richtung, nonce,
  session-key, Klartext. Nach einem DDM-Reboot neu anhängen (neue PID). **Alle am DDM
  vorgenommenen Änderungen am Ende zurücksetzen** (Hook killen, tcpdump entfernen,
  temporäre sudo-/SSH-Zugänge und `/var/tmp`-Captures löschen).

## 13. Rohdaten (lokal, NICHT im Repo)

Klartext-Logs, Keys und das Lese-Skript liegen im Session-Scratchpad
(`.../scratchpad/FINDINGS.md`, `*.log`, `read_domain.py`). Flüchtig — bei Bedarf vor
einem Reboot/Cleanup sichern. Schlüsselmaterial bleibt dort und kommt nicht ins Repo.

## 14. Gegenprobe & Command-Vokabular aus der Q-SYS-Core-Firmware (2026-12-31)

Zweite, **unabhängige** Quelle für dasselbe Protokoll: der Q-SYS-Core enthält
Audinates eigene Dante-Library. Kein Schlüsselmaterial — nur **öffentliche
Symbolnamen** (stehen in jedem Dante-Produkt), daher committbar.

### 14.1 Herkunft / Extraktionskette
`Q-SYS Designer Installer 10.5.2.exe` (InstallAware, 7-Zip-24.09-SFX, 7z ab Offset
`0x0A8E10`) → `OFFLINE/.../coreos.squash` (squashfs v4, xz) → `rootfs.img` (squashfs v4,
xz, Core-Linux) → relevante Artefakte:

| Datei | Was |
|---|---|
| `/usr/lib/libedapi.so` | Audinate **Embedded Dante API** (DAPI/ConMon/ARCP/DDP) — Symbolnamen in `.dynstr` |
| `/usr/bin/conmon_server` | ConMon-Daemon des Core (stripped) |
| `/usr/lib/libqsys-softdante.so` | QSCs **Software-Dante-Stack** (eigene PTP-Engine, §14.6) |
| `/usr/qsc/bin/dante_routing_test` | CLI über DAPI: `s <ch> "<name>@<dev>"`=subscribe, `t`=TX-Liste |
| `/usr/qsc/bin/dante_routing_cli` | Bash-Wrapper für Batch-Subscribe/Clear |
| `/etc/clock_config/*.json` | Core-eigene Clock-/PTP-Config (§14.5) |

`periph_fw.squash` → `firmwarefs.img` (1 GB) = Peripherie-Firmwares, noch nicht ausgepackt.

### 14.2 Bestätigung des PTP-Verdikts (unabhängig)
Die vollständige `conmon_audinate_clocking_control_*`-API (Setter): `subdomain`,
`subdomain_name` (**PTPv1**-Subdomain!), `preferred`, `source`, `slave_only_enabled`,
`unicast_delay_requests`, `multicast_ports_enabled`, `port_id_enabled`,
`version_specific_(ports_enabled|unicast_delay_requests)`, `transport_layer_ports_enabled`.
→ **Kein `set_v2_domain_number`.** Die PTP-V2-Domäne gibt es nur im *Status*
(`conmon_audinate_clocking_status_get_v2_domain_number`). Das bestätigt §9 aus einer
zweiten, autoritativen Quelle: unmanaged ConMon kann die V2-Domäne **nicht** setzen.

Die **einzige** Domänen-Schreibfunktion ist DDP-gewrappt und deckt sich 1:1 mit dem
`2006`-Push (§6):
- `ddp_domain_write_conmon_set_domain_payload` (baut) /
  `ddp_domain_read_conmon_set_domain_payload_request` (parst)
- `conmon_client_set_domain`, `dr_devices_set_domain`, `dapi_component_set_domain`
- `dapi_remote_component::set_domain_policy(uint)`, `::set_domain_info(dapi_core_domain_info*)`
- Clock-spezifischer Alternativpfad (ebenfalls DDP, Feld-Layout unbekannt/stripped):
  `ddp_add_clock_v2_config_request` / `ddp_clock_v2_config_write_payload` /
  `ddp_read_clock_v2_query_response`, `ddp_read_ddm_device_clock_config_request`.

Für Weg A (§10) sind das die konkreten Funktionen, die man nachbauen müsste.

### 14.3 DDP ist ein Envelope um ARCP/CMCP/ConMon
Belegt durch die `ddp_domain_read/write_*`-Paare: DDP tunnelt die Legacy-Protokolle:
- **ARCP:** `ddp_domain_{read,write}_arcp_*` (Routing-Control)
- **CMCP:** `ddp_domain_{read,write}_cmcp_*`
- **ConMon:** `ddp_domain_{read,write}_conmon_*` (monitoring, control, subscribe, register,
  addressed/aggregated monitoring, **set_domain**)
- DDP-Paketaufbau mit Routing-Header-Extensions (`ddp_packet_header_extension_routing_*`:
  address/dante_id/ddp_address/index/name), `ddp_opcode_to_string`, Status/Servo/Port-Enums.

Das erklärt den verschlüsselten 8000er-Traffic: ConMon/ARC-Nachrichten, in DDP verpackt.

### 14.4 Command-Inventar (nicht nur PTP) — direkt für `dante.py` relevant

**ConMon-Message-Familien** (je `_control` = schreiben, `_status` = lesen, `init_*` =
Template-Allocate):
`aes67`, `srate` + `srate_pullup` (Sample-Rate/Pullup), `metering`, `interface`, `enc`
(Encoding), `igmp_version`, `clocking`, `gpio`, `serial_port`, `switch_vlan`, `identify`,
`led`, `master`, `port`, `access` + `init_access`, `config`, `clear_config`,
`ptp_logging`, `codec` (+ create/iterate), `upgrade`, `video`, `haremote`
(serielle Bridge/HA), `ifstats`, `argo_addresses`, `edk_board`, `manf_versions`,
`routing_ready`.

**ARCP (ARC-Routing-Opcodes), zwei Varianten** — das Protokoll aus `dante.py`:
- `arcp_280_*` = Proto **0x2809 (AES67)** — das, was Legacy2NMOS spricht.
- `arcp_204_*` = ältere Variante (**0x2804**).
- Ops u.a.: `rx_sub_req_alloc(_str)`, `rx_subscription_{channel,host,id}`,
  `rx_channel_set_connections`, `rx_channel_connection_status(_for_intf)`,
  `rx_bundle_{addr,set_addr,chan_map}`, `tx_channel_{id,label,format,flags}`,
  `tx_bundle_{addr,set_addr}`, `rx_relabel_alloc`, `aes67_flow_info_{read,write}`,
  `280_rx_bundle_aes67` / `set_flow_class(_aes67)`, `channel_format_avail_*`.
  → Entspricht den reverse-engineerten `0x3201` (Channel-Map) / `0x3410` (Flow-Bind) /
  `0x3000` (Subscription-Status) in `dante.py`; Namen geben Feld-Bedeutungen her.

**DDP-Geräteebene (DDM→Device), `ddp_{add,read}_device_*`:** `aes67`, `dante_domain`
(Domänen-Mitgliedschaft), `erase`, `gpio`, `identify`, `lock/unlock` (+ `internal_lock`,
`lock_nonce`, `setlock`), `reboot`, `security`, `switch_led`, `switch_redundancy`,
`switch_status`, `uart_config`, `vlan_config`, `upgrade` (tftp/xmodem), `manufacturer`,
`meter_config`, `proxy_update`, `general`.

**DDP-Routing:** `manual_{rx,tx}_flow_config`, `multicast_tx_flow_config`, `flow_delete`,
`rx_sub_set`, `rx_unsub_chan`, `rx/tx_chan_label_set`, `rx/tx_chan_custom_encoding`,
`rx/tx_{chan,flow}_state`, `performance_config`, `ready_state`.

**DDP-Audio:** `rtp_config`/`rtp_query`, `chan_mute` (rx/tx Bitmasks), `sample_rate_config`,
`signal_presence_(config|data)`, `interface`, `encoding_config`, `basic`.

**DDP-Clock:** `clock_basic`/`basic2`/`basic_legacy`, `clock_config` (+ `clock_port_params`),
`clock_v2_config`/`clock_v2_query`, `clock_pullup`, `clock_monitoring`.

**DDP-mDNS:** `mdns_config`, `mdns_register_service`, `mdns_deregister_service`,
`mdns_query`. **DDP-Enroll:** `dsap_device_enrol_(request|status)`, `dsap_device_basic`.

### 14.5 Core-eigene Clock-Config (lesbare JSONs)
Nicht die Leaf-Geräte, sondern der **Core selbst** (in Q-SYS Designer einstellbar):
- `ptp-cfg.json`: `ptp_domain: 0`, `mode: "bmca"`, `ptp_priority1: 254`,
  `ptp_priority2: 100`, `ptp_backup_priority2: 101`, `announce_interval: 1`,
  `announce_receipt_timeout: 3`, `sync_interval: 0`, Interfaces `LAN A`/`LAN B`.
- `sw-dante-cfg.json`: `dante_receive_latency: "2ms"`, `dante_interface: "LAN A"`.
- `qos-cfg.json`: `ptpv2_dscp_value: 46`, `audio_dscp_value: 34`, `video_dscp_value: 26`.
- `ext-clk-cfg.json`: `sample_rate: "48 kHz"`, `clock_source: "Internal"`, Word Clock.

Zeigt: ein ST-2110-tauglicher Grandmaster (`ptp_domain` frei, `bmca`, DSCP 46) ist auf
der Core-Seite Standard — die Beschränkung liegt allein bei den **Leaf-Dante-Modulen**.

### 14.6 QSC Software-Dante (`libqsys-softdante.so`)
Eigene PTP-Engine mit `clk::ptp_t`, `ptpc::clock_t::domain_t`, `wayland::ptp_domain_t`
und protobuf-artigem `ptpipc` (PtpConfig/ServoControl/BmcState/TimeProperties). Das ist
QSCs *interne* Software-Clock des Core, nicht die ConMon-Wire-Ebene zu Fremdgeräten —
für das Legacy2NMOS-Ziel (fremde Dante-Module steuern) weniger direkt verwertbar,
aber die beste Referenz, falls man je den Core selbst als PTP-Grandmaster modelliert.

### 14.7 Werkzeuge (Reproduktion)
Entpacken ohne 7z/unsquashfs: 7z-Offset via Signatur-Scan carven, dann `bsdtar`
(libarchive ≥3.7, kann das InstallAware-7z inkl. BCJ2) für die `.squash`-Dateien,
dann `PySquashfsImage` (pure Python, xz via stdlib) für die verschachtelten squashfs.
Symbol-Inventar per `strings` auf `libedapi.so`/`libqsys-softdante.so`. Alles read-only;
die Firmware-Artefakte sind untrusted und bleiben im isolierten Scratchpad-Verzeichnis.
