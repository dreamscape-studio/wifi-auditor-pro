# Authoritative knowledge integration

Retrieved/reviewed: 2026-12-17. The app works fully offline with the
bundled structured knowledge; no dataset is fetched automatically.

## Sources

| Source | Version | Licence | How it is used |
|---|---|---|---|
| NIST SP 800-153 | SP 800-153 (2012) | US Government, public domain | WLAN recommendations converted to executable evidence-based checks (`KnowledgeBase.nistChecks`) |
| NIST NVD | NVD 2.0 | US Government, public domain | Vulnerability-class CVE references only; no bulk copy, no confirmed-vulnerable claim without product/version evidence |
| MITRE ATT&CK | Enterprise matrix | Free use with attribution | Defensive technique mapping (T1046, T1040, T1557, T1133, T1021, T1078, T1190) with detection/remediation guidance |
| CISA KEV | Catalog 2026.12.17 | US Government, public domain | Relevant subset extracted from the official JSON feed on 2026-12-17; KEV findings get priority marking |
| OWASP MAS | MASVS/MASTG | CC BY-SA 4.0 | App self-checks (storage, platform, network) |
| Android Wi-Fi docs | Android Developers | CC BY 2.5 | Permission/capability validation and honest platform limits |
| Nmap docs | nmap.org/docs.html | Reference only | Connect-scan/timeout/concurrency engineering reference; no code copied, no raw-packet assumption |

URLs are listed in `KnowledgeBase.SOURCES` and shown in the app with
version, licence, and update status.

## CISA KEV extraction (real data)

Official feed: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
Catalog version 2026.12.17, released 2026-12-17, 1,852 entries at
retrieval. Bundled subset (network/router-relevant): CVE-2017-0144,
CVE-2019-0708, CVE-2021-44228, CVE-2023-1389, CVE-2021-20090,
CVE-2022-30525, CVE-2023-28771, CVE-2018-13379, CVE-2020-3452,
CVE-2019-19781 — with vendor/product, name, date added, due date, and
known-ransomware-use exactly as published.

Verified against the catalog on 2026-12-17: CVE-2020-12695 (CallStranger)
and CVE-2017-13077 (KRACK) are **not** in KEV, so findings citing them get
no KEV priority marking. KEV marking prioritizes remediation; it does not
confirm a specific device is vulnerable — that still needs product and
version evidence.

## Update policy

Database updates, if added later, must be optional and user-initiated,
record source/version/retrieval date here, and preserve offline operation.
No third-party dataset or code is copied without licence and attribution
checks. Regression tests cover every knowledge rule (KEV lookup, search,
NIST check evaluation, source registry) in `CoreTest.java`.
