MUSE — MASTER EXECUTION ORDER
Project: WiFi Auditor Pro 4.0

Upgrade the supplied WiFi Auditor Pro Android source into a professional, offline-first Wi-Fi and local-network security auditing application. Execute changes in the project files; do not merely provide a plan, suggestions, mockups, or sample code.

CORE RULES
1. Back up the original source before editing.
2. Inspect the entire project, architecture, manifest, dependencies, build scripts, tests, and existing features.
3. Preserve working features. Implement real functionality; never use fake scan results or decorative controls.
4. Work independently through implementation, testing, fixes, and packaging. Do not stop after writing a plan.
5. Report honestly what was implemented, tested, built, or blocked.

BUILD THESE ENGINES

A. WIRELESS INTELLIGENCE
- Discover nearby Wi-Fi networks using supported Android APIs.
- Analyze SSID/BSSID where Android permits, band, channel, RSSI, signal quality, and channel congestion.
- Identify Open, WEP, WPA, WPA2, WPA3/SAE, OWE, and transition security modes.
- Detect weak configurations and suspicious changes.
- Treat similar SSIDs as indicators, never proof of an evil twin.

B. NETWORK DISCOVERY
- Identify local interface, subnet, gateway, and DNS where available.
- Discover authorized local hosts.
- Show IP, MAC only when genuinely available, and vendor only when supported by reliable data.
- Track new/missing devices and visualize network topology.
- Support IPv4; support IPv6 only where correctly implemented and tested.

C. PORT AND SERVICE ASSESSMENT
- Implement authorized TCP connect scanning.
- Allow selected ports or conservative port lists.
- Add timeouts, cancellation, rate limits, and concurrency controls.
- Identify services/versions only when supported by reliable evidence.
- Save timestamps and scan evidence.

D. ROUTER AND NETWORK SECURITY AUDIT
- Check exposed administration services and unnecessary open ports.
- Assess DNS configuration, UPnP exposure where observable, TLS certificates/configuration, and HTTP security headers.
- Audit Wi-Fi encryption and observable WPS posture without PIN attacks.
- Provide evidence, confidence, severity, impact, limitations, and remediation.

E. VULNERABILITY ASSESSMENT
- Integrate NVD CVE/CPE data and CISA KEV.
- Match vulnerabilities only when product/version evidence is sufficient.
- Include CVSS source/version and KEV status where applicable.
- Reduce false positives; an open port or guessed banner is not proof of vulnerability.
- Keep cached local data and make updates optional and user-initiated.

F. THREAT INTELLIGENCE
- Integrate relevant MITRE ATT&CK data for defensive context and detection mapping.
- Convert authoritative guidance into executable, testable security rules where technically possible.
- Keep source, version, license, and update date for every dataset/rule.

G. AUTHORIZED ACTIVE TESTING
- Require explicit scope confirmation and target allowlisting before active tests.
- Perform only controlled, non-destructive validation on owned or explicitly authorized systems.
- Enforce scope, timeouts, request limits, cancellation, and audit logs.
- Never implement credential theft, password cracking/spraying, WPS PIN attacks, handshake/PMKID capture or cracking, deauthentication, rogue-AP credential harvesting, exploit payload delivery, malware, stealth/evasion, persistence, or unauthorized lateral movement.

H. CENTRAL SECURITY INTELLIGENCE CORE
- Correlate findings from all engines.
- Validate evidence and confidence.
- Prioritize risk and explain why.
- Link applicable CVEs and defensive threat context.
- Generate practical remediation and re-test after fixes.
- Never let an AI model invent scan results or make unsupported vulnerability claims.

I. PROFESSIONAL INTERFACE
Build functional Arabic RTL and English screens: Dashboard, Wireless Analyzer, Network Map, Device Inventory, Port Scanner, Vulnerability Center, Router Audit, DNS Security, TLS Analyzer, Authorized Testing, Monitoring, Reports, Scan History, and Settings.
Use a polished dark navy/cyan/gold design. Every visible control must work or be clearly disabled with an explanation.

J. OFFLINE-FIRST AND PRIVACY
- Perform local analysis and reporting offline wherever possible.
- Store local reference databases and scan history.
- No automatic upload or telemetry.
- No collection/storage of Wi-Fi passwords.
- Make external database updates optional and user-initiated.
- Document every Android permission and why it is needed.

K. ANDROID ENGINEERING
- Review minSdk, targetSdk, manifest, and Android permission requirements.
- Respect Android restrictions on Wi-Fi scanning, location, nearby devices, MAC visibility, background execution, and hardware capabilities.
- Do not assume root, monitor mode, packet injection, or raw-packet access.
- Keep work off the main thread; implement cancellation, timeouts, and battery/memory safeguards.

AUTHORITATIVE REFERENCES
NIST WLAN guidance: https://csrc.nist.gov/pubs/sp/800/153/final
NVD: https://nvd.nist.gov/developers
MITRE ATT&CK: https://attack.mitre.org/resources/attack-data-and-tools/
CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
OWASP Mobile: https://mas.owasp.org/
Android Wi-Fi scanning: https://developer.android.com/develop/connectivity/wifi/wifi-scan
Android Wi-Fi permissions: https://developer.android.com/develop/connectivity/wifi/wifi-permissions
Nmap documentation: https://nmap.org/docs.html

Do not just download or display these references. Build structured local datasets and turn applicable information into working detection rules, validation logic, risk analysis, and remediation tests. Respect licenses and attribution.

TESTING
Add unit, integration, regression, permission, timeout, input-validation, and performance tests. Use a controlled lab or explicitly authorized devices. Clearly distinguish mocked tests from real-device tests. Never fabricate results.

DELIVERY
Provide the complete updated source project; debug and release APKs if the environment supports building them; build instructions; permission/privacy documentation; dependency and license inventory; test report and release notes; and SHA-256 checksums for files actually created.

If SDK, build tools, or signing credentials are missing, do not claim an APK was built. State exactly what is missing and prepare reproducible build instructions.

FINAL ACCEPTANCE
Do not declare completion until implemented features have been tested, limitations are documented, and build status is verified. Start by backing up and inspecting the supplied source, then execute the work in prioritized stages until the deliverables are ready.
