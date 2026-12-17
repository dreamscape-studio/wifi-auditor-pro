# WiFi Auditor Pro — Acceptance Report

Date: 2026-12-17. Version: 4.9.0 (versionCode 490).
Master prompt: `MASTER-PROMPT.md` (supplied by Nero 2026-12-17).
Untouched pre-stage backup: `backups/source-3.2.0-untouched.zip`
(729,007 bytes, SHA-256
f679564ca2b67e1736462cd701394b4b79767733c82869d082db2856102d39e1).

## v4.9.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 261/261 core tests (12 new: interval normalize/labels,
  next-run, quiet-hours wrap/disabled, new-device + posture-drop
  evaluation, quiet-when-unchanged/null-safety, rogue-AP + new-open-
  network from real BSS fixtures, downgrade vs baseline, cooldown
  suppress + severity-rise override, history cap/empty state,
  titles/summary both languages, monitor key classification +
  POST_NOTIFICATIONS explanation); release+debug signed v2/v3 same
  key, zipalign verified. Release 296,043 bytes SHA-256
  61660aa3f7a5089ff452694299b089db6958f67b671518fc86ae993c747dabf7;
  debug 287,851 bytes SHA-256
  67d52b80c48d585542638fde46992a436ddb799695736da024a078af6630b38d.
  Untouched 4.8.0 backup: `backups/source-4.8.0-untouched.zip`.
- FAILED: none in the final build. (During development: one test
  caught interval tie-breaking, fixed to prefer the longer interval;
  a stray comment broke compilation once, fixed.)
- NOT RUN: real-phone background alarm firing, notification delivery
  and permission prompt, cached-scan freshness on a real device.
- NOT IMPLEMENTED (honest scope): silent background device discovery
  (deliberate — new-device alerts come from authorized in-app
  discovery); scheduled summary reports; boot-completed rescheduling
  (alarm re-arms when the app is opened / monitoring toggled).

## v4.8.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 249/249 core tests (13 new: key classification for every
  category incl. unknown/null, summary counts/bytes, empty dashboard,
  local-only guarantee in both languages, 6 permission explanations,
  IP/MAC redaction, error-log cap/escape/redact/empty/null-safety);
  release+debug signed v2/v3 same key (cert SHA-256 9a32b066...ca0),
  zipalign verified for both. Release 287,851 bytes SHA-256 65d4083de4f4982b6a82977cbd85949e41a620be82fa7660883c4419859fd588;
  debug 283,755 bytes SHA-256 6a34dc9a02a9f5835941f0198eca2eb03d0ea319499b286eebb236642e95689a.
  Untouched 4.7.0 backup: `backups/source-4.7.0-untouched.zip`.
- FAILED: none in the final build. (First test compile failed on a
  duplicate local variable name in CoreTest; renamed, no production
  change.)
- NOT RUN: real-phone crash capture into the local log, delete-all
  flow, and visual check of the expanded Privacy card.
- NOT IMPLEMENTED (honest scope): scheduled/background monitoring and
  notifications (parity stage 18) remain next; error log records
  uncaught exceptions only, not handled errors.

## v4.7.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 236/236 core tests (18 new: subnet /24 fields, /31, /32,
  invalid-input null, IP-info RFC1918/loopback/link-local/CGNAT/
  multicast/reserved/public boundaries + honest offline note, port
  profiles sorted/deduped/nested/unknown-empty/CSV, latency
  encode-decode round-trip with malformed lines skipped, history trim
  to cap, latency stats avg/min/max/jitter + empty, hop parser
  TTL-exceeded/echo-reply/null-header-stats safety, traceroute refuses
  public target); release+debug signed v2/v3 same key (cert SHA-256
  9a32b066...ca0), zipalign verified for both. Release 283,755 bytes
  SHA-256 f5a247da5d7c0d9c808b3263e7e7d85b8aefa9079437b4ef35c17bd02d27abe8;
  debug 279,659 bytes SHA-256 e32078b6d9b5b17202c34f936f4254701069990b4f70f0088bd86cfa8a3f32f8.
  Untouched 4.6.0 backup: `backups/source-4.6.0-untouched.zip`.
- FAILED: none in the final build. (During development one new test
  caught a real bug: special-range checks for third-octet ranges such
  as 192.0.2.0/24 never matched; the range helper was fixed to take a
  full base address and the test then passed.)
- NOT RUN: real-phone traceroute (ping -t TTL behaviour and hop output
  on an actual device/network), real-phone latency-history persistence
  and UI check of the new Tools section.
- NOT IMPLEMENTED (honest scope): Wake-on-LAN scheduling and online
  whois lookup. IP info is offline scope/special-range classification
  only and says so in-app.

## v4.6.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 218/218 core tests (14 new: verdict no-data/good/attention/
  risk x2, plain Arabic verdict, top-action scan-only, top-3 cap +
  priority, calm fill steps, action text/null-safety, bottom-nav order,
  Tools sub-tab highlight, Simple/Pro disclosure, touch-target floor +
  tab clamp; screen-directory tests updated for the new tab ids);
  release+debug signed v2/v3 same key (cert SHA-256 9a32b066...ca0),
  zipalign verified. Release 279,659 bytes SHA-256 ca3d5e041d26c8624702b14ab34e23bfff9166a77e4a902f6a47e24c72eb2b94;
  debug 271,467 bytes SHA-256 f4b010e0cf81b17661c5e50ef38e5b6a7d7089f542bb744af7a3fdf5f098043a.
- FAILED: none. (Two pre-existing screen-directory tests initially
  failed against the new tab ids and were updated to the new mapping;
  no production behavior was changed to pass them.)
- NOT RUN: real-phone visual check of the redesigned Home/navigation,
  TalkBack walkthrough, font-scaling extremes. Next UX iteration
  should use Nero's phone feedback before parity stages resume.

## v4.5.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 204/204 core tests (12 new: band span grouping, channel centre
  frequencies, overlap load busy-vs-empty, least-loaded advice, empty-band
  null, heatmap avg/buckets/order, grid columns, signal trend, placement
  advice + honesty note, empty state, report limits); release+debug signed
  v2/v3 same key (cert SHA-256 9a32b066...ca0), zipalign verified. Release
  271,467 bytes SHA-256 7731dd7f7728bc69bf5fa2b6070a8b32a05f9f38e677792d0fda8b4b51643027;
  debug 267,371 bytes SHA-256 c8dfa8019cabeecaa6f42504452e438e421135188b64720a7ca1e87590233d62.
- FAILED: none.
- NOT RUN: real-phone test of spectrum graph / heatmap rendering.

## v4.4.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 192/192 core tests (15 new: camera/router/printer/TV/IoT
  fingerprints, lone-port stays UNKNOWN, TTL OS hint, null-safety,
  MAC vs randomized-MAC registry keys, merge new-device detection,
  rename + escaped round-trip, name/first-seen preservation, report
  honesty limits); release+debug signed v2/v3 same key
  (cert SHA-256 9a32b066...ca0), zipalign verified. Release 263,275 bytes
  SHA-256 e4df71e60d86390b3c80eb1c1ee08d6ada896eebb7f8b510ec7b164c2d8c1041; debug 259,179 bytes SHA-256 8b90d72e1edc21f317c02d522e9a2449acbd27e1de591df4e203bf6cb2f41d54.
- FAILED: none.
- NOT RUN: real-phone test of the fingerprint card / registry on a live
  network; hostname/mDNS evidence is not yet collected by recon (inputs
  supported, recon currently supplies MAC/vendor/ports/banners/SSDP).

## v4.3.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 177/177 core tests (14 new: exposure ranking/score/categories/
  cleartext/NONE, flat-network, sensitive-with-IoT, gateway cleartext,
  segmented subnets not flagged, clean DNS + NXDOMAIN correct, private
  answer + NXDOMAIN hijack indicators, resolver disagreement, report
  honesty limits, null-safety); release+debug signed v2/v3 same key
  (cert SHA-256 9a32b066...ca0), zipalign verified. Release 255,083 bytes
  SHA-256 d1fa852540e8db301dc8e4665a397813523ad291c3526f1a3263bd23adce5a9b; debug 250,987 bytes SHA-256 893064bfa464c64301aeee62a4ad36cd4ef0f0d1ee3d520aa40ba858c132e8c3.
- FAILED: none.
- NOT RUN: real-phone test of the active-testing card / NXDOMAIN probe
  on a live network.

## v4.2.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 163/163 core tests (11 new: band/transition/PMF summary,
  multi-signal rogue suspicion, legit mesh not flagged, config-change +
  downgrade, identical-baseline no-change, 5 GHz recommendation, honesty
  label, null-safety); release+debug signed v2/v3 same key, zipalign
  verified. Release 250,987 bytes SHA-256 40727d067451a9205903a92f29aa8d5ef0f43723f95dd85a172b583a04e39b6e;
  debug 242,795 bytes SHA-256 5146cac01b35f7dea1f8fb9d72c087f4387ed3c40c519861186fd0abfd1cf158.
- FAILED: none.
- NOT RUN: real-phone test of the wireless-intelligence card on a live scan.

## v4.1.0 stage — PASSED / FAILED / NOT RUN
- PASSED: 152/152 core tests (11 new: workflow gates, tampered-state reset,
  encode/decode, ranking order, confirmed-config labelling, safe-validation
  and report honesty notes); release+debug signed v2/v3 same key,
  zipalign verified. Release 242,795 bytes SHA-256 39b25bf03dfa03c601044474a2256695d467882eaa0b39223f393b6ceb35086f;
  debug 238,699 bytes SHA-256 85f2cb7678ab44d63d02de3d5954106524c483d613949359cbf1c64c248e89ff.
- FAILED: none.
- NOT RUN: real-phone test of the workflow card / ranking on a live scan.

## Implemented (with source files)

- Wireless intelligence: scan, SSID/BSSID, 2.4/5/6 GHz band/channel,
  congestion/overlap, Open/WEP/WPA/WPA2/WPA3-SAE/OWE/transition
  classification, weak-config findings, snapshots/diff, similar-SSID
  anomaly warnings labelled as indicators.
  (`AuditEngine.java`, `CapabilityIntel.java`, `AdvancedAudit.java`)
- Local network discovery, authorized scope only: interface/subnet/gateway/
  DNS, rate-limited host discovery, IP, MAC only when genuinely readable,
  vendor/OUI from local database, new/missing device tracking, topology map.
  IPv4 scanning; IPv6 addresses displayed when Android exposes them, IPv6
  scanning not implemented (not testable here).
  (`NetworkRecon.java`, `TopologyView.java`, `VendorDb.java`)
- Port/service assessment: TCP connect scanning, Quick (11) / Standard (29)
  / Extended (53) port lists, 300 ms connect timeout, concurrency cap 48,
  cancellation, greeting-banner collection with confirmed vs port-guessed
  identification, timestamped evidence in reports.
  (`NetworkRecon.java`)
- Router/network audit: exposed admin services, DNS resolver behavior
  (one user-initiated A query to the configured resolver), UPnP/SSDP,
  TLS certificate/protocol facts, HTTP security headers, WPS posture from
  passive data only. Findings carry evidence, confidence, severity, impact,
  remediation. (`AuditChecks.java`, `FindingEngine.java`)
- Vulnerability intelligence: vulnerability-class CVE references with
  uncertainty stated; no device is claimed vulnerable from an open port or
  guessed banner; CVSS not bundled without source/version.
  (`docs/CVE-METADATA.md`)
- Authorized testing center: in-app authorization confirmation, visible
  scope summary (connected subnet, port list, timeouts), RFC1918-only with
  oversized/public ranges refused, audit entries in scan history, retest
  before/after comparison. Prohibited features from the master prompt
  (password cracking, credential attacks, WPS PIN, handshake/PMKID capture,
  deauthentication, rogue AP, exploit delivery, malware, stealth,
  persistence, lateral movement) are not implemented.
- App experience: dashboard/score, wireless analyzer, findings, topology,
  history, reports, settings; Arabic RTL + English, dark/light, charts.
  (`MainActivity.java`, `ChartView.java`)
- Privacy/permissions: local analysis, no automatic upload, no password
  storage, each permission explained. (`docs/PERMISSIONS-PRIVACY.md`)
- Reporting: scope, timestamp, observations, open ports, verified vs
  guessed services, findings with evidence/confidence/impact/remediation,
  limitations; text/PDF/HTML/JSON/CSV exports, redacted option.

## Tests run (exact results)

- Core unit tests: **141/141 PASSED** (`src/test/.../CoreTest.java`, run by
  `build.sh` before packaging). Covers security classification incl. RSN
  edge cases, 6 GHz boundaries, CSV/JSON hardening, findings/baseline,
  private-subnet limits, banner sanitize/confirm, port profiles, device
  diff, DNS packet build/parse, HTTP header parse, TLS protocol check,
  confidence/impact.
- APK signature: v2 and v3 verified; signer certificate SHA-256
  9a32b066677165254faa7c875596e486d0299032f851883c6f4ea2cd177ccca0
  (same key as previous releases, installs over them).
- zipalign: verified.
- Mocked vs real: unit tests use synthetic packets/banners. **NOT RUN:**
  real-phone test of reconnaissance, banner collection, DNS/HTTP/TLS checks
  and topology against a live home network; no emulator/device validation
  is claimed.

## Not implemented and why

- IPv6 active scanning: not implemented; could not be tested correctly in
  this environment. IPv6 addresses are displayed only.
- Online CVE database updates: not implemented; class references are
  bundled with the policy in `docs/CVE-METADATA.md`. Any future update must
  be user-initiated with source/licence/version recorded.
- Segmentation/isolation active checks: not implemented; they need a
  controlled multi-SSID lab to avoid disrupting devices.
- Debug APK: produced since 4.0.0 (`WiFiAuditorPro-4.0.0-debug.apk`,
  debuggable verified in the manifest, standard debug key; does not
  install over release). Release signing key stays outside the project
  and is never shipped. Dependency/license inventory:
  `docs/DEPENDENCIES.md`.
- Prohibited offensive features: not implemented by design (see above).

## Android/device limitations

- Scan throttling and cached results; location permission + services
  required for scan results on Android 10+.
- Other devices' MAC addresses usually unavailable on modern Android.
- No monitor mode, packet injection, or root features.
- Hosts that ignore TCP connects on discovery ports may be missed; absence
  of a response does not prove absence of a device.

## Build status and artifacts

- Release APK: `dist/WiFiAuditorPro-4.0.0.apk`, 238,699 bytes,
  SHA-256 15f71b198c9ffeaf3a17e1fa75f70ebf336e5c76735fb0232bac6007729b3c9d.
- Debug APK: `dist/WiFiAuditorPro-4.0.0-debug.apk`, 234,603 bytes,
  SHA-256 226264e161d3a3c2cb2c48202ccb038be21b77733c1f280b89bdc585f561fa2d (debuggable, debug key).
- Named screens: 14-screen bilingual hub (Master Order 4.0 section I),
  each screen opens its real section via tab + scroll anchor
  (`ScreenDirectory.java`); covered by 4 new core tests.
- Source ZIP: `dist/WiFiAuditorPro-4.0.0-source.zip` (hash in delivery
  message, computed after final packaging).
- v3.4.0 posture dashboard + recon JSON; v3.5.0 IPv6 + accessibility;
  v3.6.0 authoritative knowledge integration (docs/KNOWLEDGE-SOURCES.md); development
  continues in verified stages every hour.
- Build: `./build.sh` (JDK 17, Android SDK platform 34 / build-tools
  34.0.0, R8, ZXing Core 3.5.3 Apache-2.0 pinned by checksum in `libs/`).

## Known defects and next steps

- Recon/banner/router checks await Nero's real-phone test on his network;
  fix any screen/button he reports.
- Arabic/English only; more languages and professional publishing prep were
  offered earlier and remain Nero's undecided choice.
- Daily improvement job continues: one verified defensive improvement per
  run, silent on no-news days.
