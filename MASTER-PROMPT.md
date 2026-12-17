MUSE — AUTONOMOUS MASTER ENGINEERING MISSION
Project: WiFi Auditor Pro
Goal: Upgrade the existing Android app into a professional Wi-Fi and local-network security auditing platform.

IMPORTANT
Work directly on the supplied project source. Do not merely write a plan or sample code. Inspect the whole project, implement features, run available tests, fix defects, and report honestly what could not be built or tested. Preserve working functionality and keep an untouched backup of the original source.

1) PROJECT AUDIT
- Inspect source files, architecture, manifest, dependencies, build scripts, tests, UI, and existing features.
- Identify security, correctness, performance, compatibility, and usability issues.
- Create a phased implementation plan, then continue executing without waiting for approval at every stage.
- Do not claim a feature works unless it has been implemented and tested.

2) WIRELESS INTELLIGENCE
Implement and improve:
- Wi-Fi network discovery using Android-supported APIs.
- SSID/BSSID display where Android permissions and device privacy rules allow.
- 2.4 GHz, 5 GHz, and 6 GHz band/channel analysis where supported.
- RSSI, signal quality, channel congestion, and channel overlap analysis.
- Security mode identification: Open, WEP, WPA, WPA2, WPA3/SAE, OWE, and transition modes.
- Detection of weak or unsafe configurations based on observable evidence.
- Historical snapshots and change detection.
- Similar-SSID/BSSID anomaly warnings, clearly labelled as indicators rather than proof of an evil twin.

3) LOCAL NETWORK DISCOVERY
For networks and devices explicitly authorized by the user:
- Identify local interface, subnet, default gateway, and DNS servers where Android exposes them.
- Discover active hosts using conservative, rate-limited methods.
- Display IP address, MAC address only when genuinely available, vendor/OUI only when supported by reliable data, and device observations.
- Track newly seen and missing devices.
- Provide a network topology view.
- Support IPv4; add IPv6 only where it can be implemented and tested correctly.
- Clearly distinguish observed facts from inferred device types.

4) PORT AND SERVICE ASSESSMENT
Within the authorized scope only:
- TCP connect scanning with configurable, conservative port lists.
- Per-host and per-port timeouts, cancellation, concurrency limits, and rate limits.
- Service identification only when supported by reliable protocol responses.
- Optional limited banner collection that avoids authentication attempts and intrusive payloads.
- Export findings with timestamps and evidence.
- Never label a service/version as confirmed when it is only guessed.

5) ROUTER AND NETWORK SECURITY AUDIT
Build non-destructive checks for:
- Exposed administration services and unnecessary open ports.
- DNS configuration and basic resolver behavior.
- UPnP exposure where observable.
- TLS certificate validity and protocol configuration for authorized endpoints.
- HTTP security headers for authorized web services.
- Wi-Fi encryption and open-network risks.
- WPS security posture using passive/observable information only; do not attempt PIN attacks.
- Segmentation/isolation checks only in a controlled environment and without disrupting devices.
Each finding must include evidence, confidence, severity, impact, and remediation guidance.

6) VULNERABILITY INTELLIGENCE
- Add a maintainable CVE metadata workflow using reputable public sources and documented update dates.
- Match CVEs only when product and version evidence is sufficient.
- Explain uncertainty and false-positive risk.
- Include CVSS data only with source and version.
- Do not claim a device is vulnerable based only on an open port or guessed banner.
- Keep offline cached data where licensing permits; make online updates optional and user-initiated.
- Track source, license, database version, and last update.

7) AUTHORIZED ACTIVE TESTING
Create a clearly separated testing center with:
- Explicit target/scope confirmation before active tests.
- Allowlist of target IPs/subnets and visible scope summary.
- Safe, non-destructive validation checks.
- Strict timeouts, request limits, cancellation, and audit logs.
- Stop immediately when a target falls outside the approved scope.
- No destructive tests and no uncontrolled scanning.
Do not implement password cracking, credential stuffing, password spraying, WPS PIN attacks, handshake/PMKID capture or cracking, deauthentication, rogue access points for credential collection, exploit payload delivery, malware, stealth/evasion, persistence, or unauthorized lateral movement.

8) PROFESSIONAL APP EXPERIENCE
Create a polished, accessible Android interface with:
- Dashboard and overall security posture.
- Wireless analyzer.
- Device inventory and network map.
- Port/service assessment.
- Router security checks.
- Vulnerability center.
- Authorized testing center.
- Scan history and evidence.
- Reports and remediation.
- Settings, privacy, and permission explanations.
Support Arabic RTL and English, responsive phone layouts, dark professional styling, clear severity labels, and readable charts. Every visible control must work; remove or disable unfinished controls honestly.

9) PRIVACY, PERMISSIONS, AND ANDROID LIMITATIONS
- Keep analysis local by default.
- Never upload scan data automatically.
- Do not collect or store Wi-Fi passwords.
- Make database updates optional and user-initiated.
- Request only permissions required by implemented features and explain each one.
- Update AndroidManifest and documentation if network sockets or other permissions are needed.
- Respect Android restrictions on Wi-Fi scans, location, nearby devices, MAC visibility, background work, and foreground services.
- Do not promise monitor mode, packet injection, arbitrary MAC access, or root-only functionality on ordinary Android devices.
- Keep work off the main thread; implement cancellation, timeouts, and battery/memory safeguards.

10) ENGINEERING AND TESTING
- Maintain clean architecture and separate UI, scanning, data, and reporting layers.
- Validate all user inputs and handle malformed network responses safely.
- Add unit, integration, regression, permission, timeout, boundary, and performance tests.
- Use a local lab or explicitly authorized devices for active tests.
- Clearly separate mocked tests from real-device tests.
- Do not fabricate test results or claim emulator/device validation if it was not performed.
- Check dependency licenses and avoid unnecessary or abandoned libraries.

11) REPORTING AND EXPORT
Generate professional reports containing:
- Scan scope and timestamp.
- Device/network observations.
- Open ports and verified services.
- Findings with evidence and confidence.
- Severity and impact.
- Remediation steps.
- Limitations and unverified items.
Support local export to practical formats such as PDF and JSON/CSV where feasible.

12) BUILD AND DELIVERY
Deliver:
- Complete updated source project.
- Debug APK and release APK if the environment supports building them.
- Build instructions and dependency/license inventory.
- Permission and privacy documentation.
- Test report and release notes.
- SHA-256 checksums for generated artifacts.
If Android SDK/build tools/signing credentials are unavailable, do not pretend an APK exists. Prepare the source for reproducible building and state exactly what is missing.

13) FINAL ACCEPTANCE REPORT
At completion, provide:
- Features implemented and their source files.
- Tests run and exact results.
- Features not implemented and why.
- Android/device limitations.
- Build status and APK path only if the file was actually created.
- SHA-256 values only for files actually generated.
- Known defects and next steps.

Start by inspecting the supplied source archive. Back up the original. Then implement in prioritized, testable stages. Do not stop after producing a plan. Never misrepresent progress, test coverage, or build status.
