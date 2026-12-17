# WiFi Auditor Pro 4.9.0

Professional, offline, defensive Wi-Fi auditing for Android 7.0+.

## Features
- Monitoring & alerts (v4.9.0, parity stage 17), one simple card in
  More: optional background checks (inexact alarm, 30m-12h) over the
  latest scan results Android holds, plain-language notifications for
  possible rogue AP / security downgrade / new open network / score
  drop, 12h cooldown, quiet hours 23:00-07:00, alert history and
  Check-now. No silent background device discovery; nothing leaves
  the device.
- Data & trust (v4.8.0, parity stage 19), inside More > Privacy (no new
  Home card): plain-language dashboard of everything stored on-device
  by category with approximate sizes, why each of the 7 declared
  permissions exists (Arabic/English), local-only guarantee, one-tap
  export of all data (existing backup), local redacted error log
  (crash entries capped at 20, IPs/MACs stripped, view/clear, never
  sent), and delete-all-my-data with explicit confirmation.
- Network tools completeness (v4.7.0, parity stage 19), inside the
  existing Tools admin card (no new Home card): subnet calculator
  (CIDR, /31 and /32 handled), offline IP scope/special-range info
  (explicitly not a whois lookup), quick/common/extended port-profile
  buttons filling the port field, traceroute to a private target via
  ICMP TTL stepping, and saved gateway-latency history (last 50
  measurements, avg/min/max/jitter) on-device. Wake-on-LAN scheduling
  and online whois lookup are NOT implemented.
- UI/UX redesign (v4.6.0, roadmap stage 1): dashboard-first Home with one
  primary scan action, plain-language verdict and top 3 steps; bottom
  navigation Home/Devices/Analyze/Tools/More; Simple vs Pro mode with
  progressive disclosure everywhere (network list, exports and advanced
  analysis hidden until expanded or Pro); first-run onboarding with
  permission education; navy/cyan/gold design system. See `docs/UI-UX.md`.
- Channel & coverage visuals (v4.5.0): per-band spectrum graph, least-loaded channel advice, coverage heatmap grid of surveyed places, AP-placement advice
- Device fingerprint database (v4.4.0): inferred device type with evidence + confidence, known-device registry with new-device alerts and user naming
- Active-testing depth (v4.3.0): LAN-visible exposure ranking, segmentation assessment, DNS manipulation indicators incl. NXDOMAIN probe (configured resolver only)
- Wireless protocol intelligence (v4.2.0): WPA2/WPA3 transition + PMF analysis, multi-signal possible-rogue-AP warnings (verify, not proof), configuration-change/downgrade detection vs a saved baseline, 5 GHz channel recommendation
- Arabic/English interface with RTL support
- Nearby Wi-Fi scan: SSID, BSSID, vendor (10,407 offline OUI records), band, channel, width, signal
- Security scoring for Open/WEP/WPA/WPA2/WPA3/Enterprise, TKIP and advertised WPS
- Search and filters: all, risks, 2.4 GHz, 5/6 GHz
- 2.4 GHz channel congestion analysis for channels 1/6/11 and 5/6 GHz channel counts
- Per-network recommendations and shareable/copyable audit report
- Local-only passphrase strength checker and strong passphrase generator
- Router hardening checklist with on-device progress
- Duplicate/suspicious SSID and open-clone warnings
- JSON/CSV export, scan snapshots and new/disappeared comparison
- Live signal monitor and standard Wi-Fi QR code/payload generator for your own network (ZXing)
- No Internet permission, no analytics, no account, no automatic data transmission

## Safety boundary
This is a defensive auditor. It does not join networks, guess or crack passwords,
capture handshakes/PMKID, generate WPS PINs, list default router credentials,
perform deauthentication, or use monitor mode/root attacks.

Use it only on networks you own or are explicitly authorized to audit.

## Build
Requires Android SDK platform 34/build-tools 34.0.0 and JDK 17.

```bash
./build.sh
```

Output: `dist/WiFiAuditorPro-4.7.0.apk` (release) and
`dist/WiFiAuditorPro-4.7.0-debug.apk` (debuggable, debug key; does not
install over the release build).

Keep the release keystore outside the project, private and backed up; future
updates must be signed with the same key to install over this version. The
build reads its password from `WIFI_AUDITOR_KEYSTORE_PASSWORD` or a private
config file outside the project.

## Open-source components
See `THIRD_PARTY_NOTICES.md`. The only bundled third-party runtime library is
ZXing Core 3.5.3 (Apache License 2.0) for local QR generation. No AI model is
bundled: it would add size, battery use and privacy risk without improving a
deterministic Wi-Fi audit.

## العربية

WiFi Auditor Pro تطبيق أندرويد دفاعي يعمل دون إنترنت لفحص إعدادات الواي فاي:
الحماية، القنوات، الازدحام، الشبكات المكررة أو المشبوهة، قوة كلمة مرور شبكتك،
وتحصين الراوتر. لا يتصل بالشبكات ولا يخمّن كلمات المرور ولا يجمع بيانات.
القنوات وقدرة الإرسال المسموحة تختلف حسب الدولة؛ تحقق من القواعد المحلية.
- Sort by signal/security/channel/name, current-connection/gateway diagnostics,
  router-admin shortcut for your own gateway, scan history, redacted PDF report,
  QR image sharing, and light/dark themes
- Site survey with per-location coverage statistics and CSV export
- Security/channel charts and signal trend sparkline
- Wi-Fi generation, PMF, cipher/AKM and interference intelligence
- HTML report, JSON backup/restore, home-screen widget, Quick Settings tile,
  launcher shortcuts, and R8-optimized release build
- v3.1.0 UI/UX: gradient header/hero, floating icon navigation, score ring,
  signal bars, security badges, elevated rounded cards, tab transitions,
  haptics, responsive tablet padding, and refined light/dark themes
- v3.1.1 accuracy fix: generic RSN no longer implies WPA2, so RSN-SAE is
  WPA3-only and RSN-OWE is OWE; precise 6 GHz channel/band boundaries and
  hardened CSV/JSON export escaping
- Advanced Intelligence: Critical/High/Medium/Low findings with evidence,
  automatic remediation, and vulnerability-class CVE references (with a
  disclaimer that they do not confirm a specific device is exploitable)
- Professional Reporting: severity summary, evidence per finding, test log,
  and before/after remediation comparison against a saved baseline, included
  in text/PDF/HTML exports
- Authorized reconnaissance and vulnerability assessment (v3.2.0): device
  discovery, exposed port/service identification, gateway inventory, and
  UPnP/SSDP check on the connected private subnet only, after an in-app
  authorization confirmation. Connect-only checks: no data sent to services,
  no login attempts, no password guessing, no exploitation. Public ranges
  and oversized subnets are refused. Findings merge into the severity report,
  and re-running after remediation shows a before/after risky-finding count.
  The INTERNET permission exists only because Android requires it for any
  socket, including LAN-only checks; the app has no server and sends nothing
  to the Internet.

- Master-prompt stage (v3.3.0): greeting-banner collection with confirmed vs
  port-guessed service identification, Quick/Standard/Extended port lists,
  router checks (DNS resolver behavior, HTTP security headers, TLS
  certificate/protocol facts), confidence and impact on every finding,
  new/missing device tracking, and a LAN topology map. Untouched 3.2.0
  source backup in `backups/source-3.2.0-untouched.zip`; acceptance report
  in `ACCEPTANCE-REPORT.md`; CVE metadata policy in `docs/CVE-METADATA.md`.

- Continuous staged development (v3.4.0): overall security posture dashboard
  (transparent weighted grade + top actions) and machine-readable JSON export
  of reconnaissance scope/hosts/findings, full or redacted. Development runs
  in verified stages every hour; delivery only for verified releases
  inside Nero's message window.

- v3.5.0: IPv6 address classification and global-IPv6 exposure warning in
  connection diagnostics; accessibility pass (posture grade description,
  live-region recon status, topology map description).

- v3.6.0 authoritative knowledge integration: structured offline knowledge
  base (NIST SP 800-153 executable checks, NIST NVD class references, MITRE
  ATT&CK defensive mapping, real CISA KEV subset extracted 2026-12-17 from
  catalog 2026.12.17 with KEV priority marking, OWASP MAS self-checks,
  Android capability checks, Nmap as engineering reference), searchable
  offline, with source attribution/license/update status per source.
  See docs/KNOWLEDGE-SOURCES.md.

- v3.7.0 knowledge as active tools: MITRE ATT&CK exposure detection from
  current findings/recon evidence, OWASP MAS runtime self-check from actual
  app facts (backup/cleartext/debuggable/permissions), and a live Android
  capability validator (Wi-Fi, location permission/services, 5/6 GHz bands).

- v3.8.0 authorized-testing controls: optional target allowlist (private
  RFC1918 only, public addresses dropped), scan cancellation, persistent
  active-test audit log, CVSS v3.1 scores from NIST NVD on every KEV entry,
  and a Vulnerability Center ranking KEV by CVSS.

- v3.9.0 professional admin tools (competitor-grade, defensive):
  Wake-on-LAN magic packets, ICMP ping with jitter/loss, single-host
  custom port check with ranges, DNS lookup, gateway latency measurement.
  Active targets restricted to private RFC1918 addresses.

- v4.0.0 named professional screens: bilingual hub in the Analyze tab
  (Dashboard, Wireless Analyzer, Network Map, Device Inventory, Port
  Scanner, Vulnerability Center, Router Audit, DNS Security, TLS
  Analyzer, Authorized Testing, Monitoring, Reports, Scan History,
  Settings), each opening its real working section; debug APK alongside
  release; dependency/license inventory in `docs/DEPENDENCIES.md`.

- v4.2.0 authorized pen-test workflow: gated state machine
  (scope→authorization→recon→enumeration→vuln assessment→safe validation→
  risk→remediation→retest→report; active phases locked without written
  scope + explicit authorization), attack-surface ranking
  (severity × confidence × exploitability), confirmed-configuration vs
  potential labelling, safe non-destructive validation plans (lab-only
  PoC), workflow + ranking in reports. 152/152 tests; release APK 242,795
  bytes, SHA-256 39b25bf03dfa03c601044474a2256695d467882eaa0b39223f393b6ceb35086f. NOT RUN: real-phone test.
