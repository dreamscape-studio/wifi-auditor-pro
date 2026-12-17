# Dependency and license inventory (refreshed 2026-12-17, v4.0.0)

## Bundled runtime libraries
| Component | Version | License | Use | File | SHA-256 |
|---|---|---|---|---|---|
| ZXing Core | 3.5.3 | Apache License 2.0 (`licenses/ZXING-APACHE-2.0.txt`) | Local Wi-Fi QR generation | `libs/zxing-core-3.5.3.jar` | pinned in `libs/SHA256SUMS`, verified by `build.sh` on every build |

No other third-party runtime library is bundled. No analytics, ads,
tracking, or network SDKs. No AI model is bundled.

## Bundled data
- IEEE OUI vendor prefixes/organization names (public IEEE Registration
  Authority data) for offline vendor lookup — see `THIRD_PARTY_NOTICES.md`.
- CISA KEV subset + NIST NVD CVSS scores + NIST SP 800-153 / MITRE ATT&CK /
  OWASP MAS structured guidance — sources, versions and licences in
  `docs/KNOWLEDGE-SOURCES.md`. Data is bundled offline; updates are never
  automatic.

## Build-time only (not shipped in the APK)
- Android SDK platform 34 / build-tools 34.0.0 (aapt2, d8/R8, zipalign,
  apksigner) — Android SDK License.
- OpenJDK 17 — GPLv2 with Classpath Exception.

## Builds
- Release: `dist/WiFiAuditorPro-4.0.0.apk`, R8-optimized, signed with the
  project's release key (kept outside the project, never shipped);
  installs over previous releases.
- Debug: `dist/WiFiAuditorPro-4.0.0-debug.apk`, `android:debuggable=true`,
  signed with the standard Android debug key. It does NOT install over
  the release build (different signing key) and is for development only.
