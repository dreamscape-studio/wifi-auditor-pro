# WiFi Auditor Pro — Changelog

Defensive offline Wi-Fi auditing only. Nero's standing order (2026-12-17):
keep developing, improving and fixing continuously. A daily improvement run
reviews the app, ships one meaningful verified improvement or fix when ready,
and stays silent when there is nothing real to deliver.

## 4.9.0 — 2026-12-17
- MONITORING & ALERTS (parity stage 17), one simple card in More per the
  UX rule (one primary on/off action, plain Arabic/English status,
  52dp targets, empty states): optional background checks via inexact
  repeating alarm (30m/1h/3h/6h/12h, no exact-alarm permission) reading
  the latest scan results Android holds (background scans are OS-
  throttled — stated in-app), alerting on possible rogue AP, known-
  network security downgrade vs baseline, new open network vs the
  SSIDs known when enabled, and security-score drop >= 15; 12h
  per-alert cooldown (severity rise breaks it), quiet hours 23:00-
  07:00 (recorded, no notification), alert history (cap 100, view/
  clear), Check-now button, POST_NOTIFICATIONS requested only when
  enabling and explained in Data & trust (now 7 permissions).
  New-device evaluation exists in the engine; background device
  discovery is deliberately NOT run silently — that stays with the
  user's authorized in-app discovery. `Monitoring.java` (pure logic)
  + `MonitorReceiver.java`. Delete-all-data also cancels monitoring.
- Untouched 4.8.0 backup: `backups/source-4.8.0-untouched.zip`.
- 261/261 core tests passed (12 new); release signed (v2/v3, same key)
  and zipaligned. Release APK 296,043 bytes, SHA-256 61660aa3f7a5089ff452694299b089db6958f67b671518fc86ae993c747dabf7.
  Debug APK 287,851 bytes, SHA-256 67d52b80c48d585542638fde46992a436ddb799695736da024a078af6630b38d.
  NOT RUN: real-phone background alarm/notification delivery check.

## 4.8.0 — 2026-12-17
- DATA & TRUST (parity stage 19), integrated into the existing More >
  Privacy card per the UX rule (no new crowded Home card; 52dp buttons,
  plain Arabic/English, empty states): on-device data dashboard by
  category (settings/history/devices/survey/baselines/logs/other —
  unknown keys shown, never hidden) with key counts and approximate
  bytes, explanation for each of the 6 manifest permissions,
  local-only guarantee, export-all-data via the existing backup,
  local error log (uncaught-exception handler stores a redacted
  one-line entry, cap 20, IPs/MACs stripped, view/clear in-app, never
  sent), and delete-all-my-data with explicit confirmation returning
  the UI to defaults. `DataTrust.java` (pure logic).
- Untouched 4.7.0 backup: `backups/source-4.7.0-untouched.zip`.
- 249/249 core tests passed (13 new); release signed (v2/v3, same key)
  and zipaligned. Release APK 287,851 bytes, SHA-256 65d4083de4f4982b6a82977cbd85949e41a620be82fa7660883c4419859fd588.
  Debug APK 283,755 bytes, SHA-256 6a34dc9a02a9f5835941f0198eca2eb03d0ea319499b286eebb236642e95689a.
  NOT RUN: real-phone crash-log capture / delete-all check.

## 4.7.0 — 2026-12-17
- NETWORK TOOLS COMPLETENESS (parity stage 19), integrated into the
  existing admin-tools card in Tools per the UX rule (no new crowded
  Home card; 48dp buttons, plain Arabic/English, empty/error states):
  subnet calculator (CIDR parse, network/broadcast/first/last host,
  host count, netmask/wildcard, RFC 3021 /31 and /32 handled, invalid
  input rejected), offline IP info (private/loopback/link-local/CGNAT/
  multicast/reserved/public + special-range name — offline
  classification only, explicitly not a whois ownership lookup),
  quick/common/extended port-profile buttons that fill the existing
  ports field (nothing scans until the user taps Check ports),
  traceroute to a private target only (ping -c1 -W1 with incrementing
  TTL, hop lines parsed, silent hops shown as *, stops at the target
  reply), and gateway-latency history persisted on-device (last 50
  measurements; count/avg/min/max/jitter + latest values, empty state
  before the first measurement). `NetworkTools.java` (pure logic) +
  `AdminTools.traceroute`. NOT implemented: Wake-on-LAN scheduling,
  online whois lookup.
- Untouched 4.6.0 backup: `backups/source-4.6.0-untouched.zip`.
- 236/236 core tests passed (18 new); release signed (v2/v3, same key)
  and zipaligned. Release APK 283,755 bytes, SHA-256
  f5a247da5d7c0d9c808b3263e7e7d85b8aefa9079437b4ef35c17bd02d27abe8.
  Debug APK 279,659 bytes, SHA-256
  e32078b6d9b5b17202c34f936f4254701069990b4f70f0088bd86cfa8a3f32f8.
  NOT RUN: real-phone traceroute / latency-history check.

## 4.6.0 — 2026-12-17
- UI/UX REDESIGN (roadmap stage 1, Nero's top priority: the app was
  hard, crowded, poor UX): dashboard-first Home with ONE primary scan
  action, plain-language verdict (good / needs attention / risk / no
  scan yet) and at most 3 tappable top steps leading to the real fixing
  tool; bottom navigation Home/Devices/Analyze/Tools/More (Devices
  gathers connection + authorized discovery + fingerprinting; Tools is
  one clear list; More holds mode/language/theme/screens/history/
  privacy); Simple vs Pro mode persisted, Simple is the default —
  network list, search/filters, JSON/CSV/snapshot/PDF exports and the
  advanced Analyze card stack are progressive disclosure, expanded by
  default only in Pro; first-run onboarding (3 steps + permission
  education + Simple/Pro choice); navy/cyan/gold design tokens, 48dp
  touch-target floor, TalkBack descriptions + polite live region on the
  verdict. `UiModel.java`, `docs/UI-UX.md`. No feature removed: legacy
  tab ids/anchors/shortcuts preserved, professional screens remapped.
- Also fixed stale in-app version labels (header v3.9.0, about 4.1.0)
  and inaccurate "no Internet permission" texts.
- Untouched 4.5.0 backup: `backups/source-4.5.0-untouched.zip`.
- 218/218 core tests passed (14 new UiModel tests); release signed
  (v2/v3, same key) and zipaligned. Release APK 279,659 bytes, SHA-256
  ca3d5e041d26c8624702b14ab34e23bfff9166a77e4a902f6a47e24c72eb2b94. Debug APK 271,467 bytes, SHA-256 f4b010e0cf81b17661c5e50ef38e5b6a7d7089f542bb744af7a3fdf5f098043a.
  NOT RUN: real-phone visual/TalkBack check.

## 4.5.0 — 2026-12-17
- CHANNEL & COVERAGE VISUALS (parity stage 18): per-band (2.4/5/6 GHz)
  channel spectrum graph — each observed AP drawn as a trapezoid over
  its real channel width, height from real signal level, candidate
  channel ticks; signal-weighted overlap load with least/most-loaded
  channel advice per band (labelled estimate, not measured airtime).
- Coverage heatmap grid from site-survey places (avg/min/max, colour
  buckets, first-seen order — explicitly a labelled grid of user-named
  places, NOT a floor plan), AP-placement advice naming the weakest
  measured place, and signal-over-time trend. Bilingual card in Analyze
  tab + report section. `ChannelVisuals.java`, `SpectrumView.java`,
  `HeatmapView.java`.
- Untouched 4.4.0 backup: `backups/source-4.4.0-untouched.zip`.
- 204/204 core tests passed; release signed (v2/v3, same key) and
  zipaligned. Release APK 271,467 bytes, SHA-256 7731dd7f7728bc69bf5fa2b6070a8b32a05f9f38e677792d0fda8b4b51643027.
  Debug APK 267,371 bytes, SHA-256 c8dfa8019cabeecaa6f42504452e438e421135188b64720a7ca1e87590233d62.
  NOT RUN: real-phone test.

## 4.4.0 — 2026-12-17
- DEVICE FINGERPRINT DATABASE (parity stage 17): offline inference of
  device type (router/printer/camera/NAS/TV-media/phone/computer/console/
  smart-home/server) from hostname patterns, vendor/OUI, open-port
  signatures, banners, SSDP/mDNS service strings and TTL OS hint; every
  result carries evidence codes + HIGH/MEDIUM/LOW confidence and is
  labelled inferred-not-proof (a lone web port stays UNKNOWN). Per-type
  defensive advice, bilingual card in Analyze tab + report section.
- Known-device registry: save observed devices as known (stable MAC key,
  weaker ip: key when MAC is randomized/unreadable), new/unregistered
  device alerts, user naming per device (IP=name), first/last-seen
  preserved across merges, escaped encode/decode. `DeviceFingerprint.java`.
- Untouched 4.3.0 backup: `backups/source-4.3.0-untouched.zip`.
- 192/192 core tests passed; release signed (v2/v3, same key) and
  zipaligned. Release APK 263,275 bytes, SHA-256 e4df71e60d86390b3c80eb1c1ee08d6ada896eebb7f8b510ec7b164c2d8c1041.
  Debug APK 259,179 bytes, SHA-256 8b90d72e1edc21f317c02d522e9a2449acbd27e1de591df4e203bf6cb2f41d54.
  NOT RUN: real-phone test.

## 4.3.0 — 2026-12-17
- ACTIVE TESTING DEPTH (roadmap stage): LAN-visible firewall/service
  exposure ranking per host (management/file-sharing/database/IoT-media/
  web-admin categories, cleartext-management flag, gateway weighting;
  explicitly LAN-only, never proof of Internet exposure), segmentation
  assessment from one vantage point (flat-network, sensitive-hosts-with-IoT,
  gateway cleartext admin; isolation cannot be proven from here), and DNS
  manipulation indicators (private answer for a public name, NXDOMAIN
  hijack via a nonexistent-name probe to the configured resolver only,
  resolver disagreement) labelled verify-not-proof. Bilingual card in
  Analyze tab + report section. `ActiveTestingIntel.java`.
- Untouched 4.2.0 backup: `backups/source-4.2.0-untouched.zip`.
- 177/177 core tests passed; release signed (v2/v3, same key) and
  zipaligned. Release APK 255,083 bytes, SHA-256 d1fa852540e8db301dc8e4665a397813523ad291c3526f1a3263bd23adce5a9b.
  Debug APK 250,987 bytes, SHA-256 893064bfa464c64301aeee62a4ad36cd4ef0f0d1ee3d520aa40ba858c132e8c3.
  NOT RUN: real-phone test.

## 4.2.0 — 2026-12-17
- WIRELESS PROTOCOL INTELLIGENCE (roadmap stage 4): band-environment
  summary (2.4/5/6 GHz), WPA2/WPA3 transition vs WPA3-only counts, PMF
  state counts (required/capable/expected-with-WPA3/absent).
- Multi-signal rogue-AP suspicion: same-SSID groups scored on independent
  signals (open/WEP clone of secured SSID, security-score spread ≥40,
  different vendor OUIs excluding locally-administered MACs, weaker twin
  ≥15 dB stronger); "suspicious" needs ≥2 signals and is always labelled
  possible/verify, never proof. Legit same-vendor mesh not flagged (test).
- Configuration-change detection: save a wireless baseline (BSSID →
  security/channel), later scans flag security downgrades and channel
  changes for the same BSSID. 5 GHz least-loaded common non-DFS channel
  recommendation with signal-weighted width overlap. Bilingual card in
  Analyze tab + report section. `WirelessIntel.java`.
- Untouched 4.1.0 backup: `backups/source-4.1.0-untouched.zip`.
- 163/163 core tests passed; release signed (v2/v3, same key) and
  zipaligned. Release APK 250,987 bytes, SHA-256 40727d067451a9205903a92f29aa8d5ef0f43723f95dd85a172b583a04e39b6e.
  Debug APK 242,795 bytes, SHA-256 5146cac01b35f7dea1f8fb9d72c087f4387ed3c40c519861186fd0abfd1cf158.
  NOT RUN: real-phone test.

## 4.1.0 — 2026-12-17
- OFFENSIVE ENGINE workflow (roadmap stage 1): authorized pen-test state
  machine (scope→authorization→recon→enumeration→vuln assessment→safe
  validation→risk→remediation→retest→report) with hard gates — active
  phases refuse to advance without written scope + explicit authorization,
  and a tampered stored state resets to scope. Persisted engagement,
  bilingual workflow card in the Analyze tab, workflow section in reports.
- Attack-surface ranking: score = severity weight × confidence ×
  exploitability (KEV 1.0 / CVE class 0.8 / configuration 0.55);
  confirmed-configuration vs potential labelling ("confirmed" = insecure
  config directly observed, never a device proven exploitable); safe
  non-destructive validation plan, lab-only PoC. `PentestWorkflow.java`.
- Untouched 4.0.0 backup: `backups/source-4.0.0-untouched.zip`.
- 152/152 core tests passed; release signed (v2/v3, same key) and
  zipaligned. Release APK 242,795 bytes, SHA-256 39b25bf03dfa03c601044474a2256695d467882eaa0b39223f393b6ceb35086f.
  Debug APK 238,699 bytes, SHA-256 85f2cb7678ab44d63d02de3d5954106524c483d613949359cbf1c64c248e89ff.
  NOT RUN: real-phone test.

## 4.0.0 — 2026-12-17
- Named professional screens (Master Order 4.0 section I): a bilingual
  "Professional screens" hub at the top of the Analyze tab with all 14
  screens — Dashboard, Wireless Analyzer, Network Map, Device Inventory,
  Port Scanner, Vulnerability Center, Router Audit, DNS Security,
  TLS Analyzer, Authorized Testing, Monitoring, Reports, Scan History,
  Settings. Each opens its real working section (tab + scroll anchor);
  no decorative controls. Screen model in `ScreenDirectory.java`.
- Debug APK alongside release (`WiFiAuditorPro-4.0.0-debug.apk`,
  debuggable, standard debug key; does not install over release) and
  refreshed dependency/license inventory (`docs/DEPENDENCIES.md`).
- Untouched 3.9.0 backup: `backups/source-3.9.0-untouched.zip`.
- 141/141 core tests passed; release signed (v2/v3, same key) and
  zipaligned. Release APK 238,699 bytes, SHA-256 15f71b198c9ffeaf3a17e1fa75f70ebf336e5c76735fb0232bac6007729b3c9d.
  Debug APK 234,603 bytes, SHA-256 226264e161d3a3c2cb2c48202ccb038be21b77733c1f280b89bdc585f561fa2d.
  NOT RUN: real-phone test.

## 3.9.0 — 2026-12-17
- Professional admin tools: Wake-on-LAN, ICMP ping (jitter/loss),
  single-host custom port check with ranges, DNS lookup, gateway latency.
  Active targets restricted to private RFC1918 addresses.
- Nero's standing order: every new version is also uploaded to the app's
  Google Drive folder (مشاريع/Wifi Auditor).
- 137/137 core tests passed; signed (v2/v3, same key) and zipaligned.
  APK 234,603 bytes, SHA-256
  da778c29db5fb8084735faf7dc7d431682eb56484ccc8051095ec52234d4e750.
  NOT RUN: real-phone test.

## 3.8.0 — 2026-12-17
- Authorized-testing controls (Master Order 4.0 gap 1): optional target
  allowlist (private RFC1918 only; public addresses dropped, never scanned),
  scan cancellation surfaced, persistent active-test audit log (start/
  complete/cancel with scope, capped 50 entries).
- CVSS v3.1 scores from NIST NVD retrieved 2026-12-17 on all 10 KEV
  entries (Log4Shell 10.0, BlueKeep 9.8, EternalBlue 8.8, Cisco ASA 7.5...)
  and a Vulnerability Center ranking KEV by CVSS with applicability limits.
- 127/127 core tests passed; signed (v2/v3, same key) and zipaligned.
  APK 230,507 bytes, SHA-256
  31cd98b1c9850db6c84446826e001cb85d174e16bc5573883c21a7cfdabeb77f.
  NOT RUN: real-phone test.

## 3.7.0 — 2026-12-17
- Knowledge as active tools: MITRE ATT&CK exposure detection from current
  findings/recon evidence, OWASP MAS runtime self-check from actual app
  facts (backup/cleartext/debuggable/permission count), live Android
  capability validator (Wi-Fi, location permission/services, 5/6 GHz).
- Master Order 4.0 received and saved as MASTER-ORDER-4.0.md; untouched
  backup backups/source-3.7.0-before-4.0.zip. Remaining 4.0 gaps queued:
  target allowlist + cancellation + audit log for active tests, CVSS
  metadata, named screens reorganization, debug APK.
- 121/121 core tests passed; signed (v2/v3, same key) and zipaligned.
  APK 230,507 bytes, SHA-256
  00f37f9b674cc77026e86a20ac43996cb5dade38ae55f94afa80655c33bb5530.
  NOT RUN: real-phone test.

## 3.6.0 — 2026-12-17
- Authoritative knowledge integration: structured offline KnowledgeBase
  (NIST SP 800-153 executable checks with PASS/FAIL/UNKNOWN evidence,
  NIST NVD class references, MITRE ATT&CK defensive mapping, OWASP MAS
  self-checks, Android capability checks, Nmap engineering reference),
  searchable offline in the Analyze tab with source/license/update status.
- Real CISA KEV subset extracted 2026-12-17 from official catalog
  2026.12.17 (1,852 entries); KEV priority marking on findings.
  Verified: CVE-2017-0144/CVE-2019-0708 in KEV (known ransomware use);
  CVE-2020-12695/CVE-2017-13077 not in KEV. Docs: docs/KNOWLEDGE-SOURCES.md.
- 116/116 core tests passed; signed (v2/v3, same key) and zipaligned.
  APK 226,411 bytes, SHA-256
  8826795bf8662187df5b674affc50c5c4245d3e2583afa1a61a9b4d074f85b1b.
  NOT RUN: real-phone test.

## 3.5.0 — 2026-12-17
- Development cadence tightened at Nero's order: verified stage every hour,
  each run continues with the next stage; delivery only in message window.
- IPv6 classification (link-local/ULA/global) with global-IPv6 exposure
  warning in connection diagnostics.
- Accessibility: posture grade description, live-region recon status,
  topology map description.
- 100/100 core tests passed; signed (v2/v3, same key) and zipaligned.
  APK 214,123 bytes, SHA-256
  d5cba79d5f64c9b8f8c5c72c8b5e4f24a21075d4c9f33a8c876f7eb3cb23ac9f.
  NOT RUN: real-phone test.

## 3.4.0 — 2026-12-17
- Continuous staged development order: verified stage every 3 hours,
  delivery only for verified releases inside Nero's message window.
- Overall security posture dashboard: transparent weighted grade (A-F,
  Critical -25 / High -12 / Medium -5 / Low -1) with top actions.
- Machine-readable JSON export of reconnaissance scope/hosts/findings,
  full or redacted.
- 93/93 core tests passed; signed (v2/v3, same key) and zipaligned.
  APK 214,123 bytes, SHA-256
  251b5eba43484c9ddc792c4697dde761039e1436d2e1e7751804d4cf447ce49a.
  NOT RUN: real-phone test.

## 3.3.0 — 2026-12-17
- Master-prompt stage (MASTER-PROMPT.md): greeting-banner collection with
  confirmed vs port-guessed service identification; Quick/Standard/Extended
  port lists; router checks (DNS resolver behavior, HTTP security headers,
  TLS certificate/protocol facts); confidence and impact on every finding;
  new/missing device tracking; LAN topology map; visible authorized-scope
  summary; limitations section in reports.
- Docs: ACCEPTANCE-REPORT.md, docs/CVE-METADATA.md,
  docs/PERMISSIONS-PRIVACY.md. Untouched 3.2.0 backup in backups/.
- 88/88 core tests passed; signed (v2/v3, same key) and zipaligned.
  APK 214,123 bytes, SHA-256
  c347b87e5e7fdfcc8c821cdff5ef913c7d696bcd339590d952da8b1dc36fa34a.
  NOT RUN: real-phone recon/banner/router-check test on a live network.

## 3.2.0 — 2026-12-17
- Advanced Intelligence findings (Critical/High/Medium/Low) with evidence,
  automatic remediation and vulnerability-class CVE references.
- Professional reporting with test log and before/after baseline comparison
  in the Analyze tab and in text/PDF/HTML exports.
- Security/channel charts now actually rendered in the Analyze tab.
- Authorized reconnaissance + vulnerability assessment: device discovery,
  exposed ports/services, gateway inventory, UPnP/SSDP check on the
  connected RFC1918 subnet only, gated by an in-app authorization
  confirmation. Connect-only; no login attempts, guessing, or exploitation.
  Public/oversized ranges refused. Retest comparison after remediation.
- INTERNET permission added solely because Android requires it for LAN
  sockets; no server, nothing sent to the Internet.
- 71/71 core tests passed; signed (v2/v3) and zipaligned. APK 201,835 bytes,
  SHA-256 faad9466f867b8968b990503900aaaf01edd9f03b13268e312161913afb31f43.
  NOT RUN: real-phone test of reconnaissance against a live home network.

## 3.1.1 — 2026-12-17
- Accuracy fix: generic RSN no longer implies WPA2. RSN-SAE classifies as
  WPA3-only, RSN-PSK+RSN-SAE as WPA2/WPA3 transition, RSN-OWE as OWE,
  RSN-EAP as WPA2-Enterprise, bare RSN stays unclassified.
- Precise 6 GHz boundaries: channel 1 = 5955 MHz, channel 233 = 7115 MHz,
  band starts at 5925 MHz.
- Hardened CSV (control characters stripped, formula injection neutralized
  even with leading space) and JSON (U+2028/U+2029 escaped) exports.
- 48/48 core tests passed; signed and zipaligned; not yet tested on a real phone.

## 3.1.0 — 2026-12-17
- UI/UX redesign: gradient header/hero, floating icon navigation, score ring,
  signal bars, security badges, elevated rounded cards, tab transitions,
  haptics, responsive tablet padding, refined light/dark themes.

## 3.0.0 — 2026-12-17
- Site survey, security/channel charts, signal sparkline, Wi-Fi generation /
  PMF / cipher / AKM / interference intelligence, HTML report, JSON
  backup/restore, widget, Quick Settings tile, launcher shortcuts, R8 build.

## 2.3.0 — 2026-12-17
- Sorting, connection/gateway diagnostics, router-admin shortcut, scan
  history, PDF report, QR image sharing, light/dark themes.

## 2.2.1 — 2026-12-17
- Defensive rebuild of the uploaded APK: scan/security scoring, channel
  congestion, duplicate/suspicious SSID warnings, vendor OUI lookup,
  passphrase strength/generator, QR via ZXing, hardening checklist,
  redacted/full reports, JSON/CSV, snapshots. No Internet permission.

