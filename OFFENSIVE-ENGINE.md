# Offensive Security Engine — Authorized Penetration Testing

Received from Nero 2026-12-17. Genuine active security testing within
authorized scope only; no simulated buttons.

1. Active Reconnaissance: authorized host discovery, TCP port scanning,
   service/version detection, topology mapping, attack-surface enumeration,
   exposed management interfaces.
2. Security Validation: safe non-destructive checks, insecure-config
   verification, exposed services/weak policies, outdated software with
   confirmed-version CVE correlation, confirmed vs potential findings.
3. Web & Router Penetration Testing: HTTP/HTTPS config, TLS certs and
   protocols, security headers, authentication configuration assessment
   without collecting credentials, safe admin-interface testing, DNS and
   UPnP security.
4. Controlled Exploit Validation: safe proof-of-concept validation for
   authorized laboratory targets only, isolated environments, never
   destructive payloads, never third-party compromise, evidence and
   rollback requirements recorded.
5. Attack Surface Analysis: reachable hosts/ports/services/weaknesses map,
   ranked by severity, exploitability, confidence, evidence per finding.
6. Professional Workflow: scope, authorization, reconnaissance,
   enumeration, vulnerability assessment, safe validation, risk analysis,
   remediation, retesting, final penetration testing report.
7. Safety: explicit authorization + allowlists, no credential theft or
   cracking, no WPS PIN attacks, no handshake/PMKID capture or cracking,
   no deauthentication or DoS, no stealth/persistence/unauthorized lateral
   movement, strict rate limits, cancellation, audit logs.

Android limitations documented honestly: no monitor mode, packet
injection, root-only, or raw-packet claims unless implemented and tested.
