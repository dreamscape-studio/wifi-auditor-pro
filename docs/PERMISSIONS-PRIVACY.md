# Permissions and privacy

WiFi Auditor Pro analyzes locally. Nothing is uploaded automatically, no
account exists, and Wi-Fi passwords are never collected or stored (the
password tab evaluates strength locally and generates passphrases/QR codes
on-device).

| Permission | Why it exists |
|---|---|
| `ACCESS_WIFI_STATE` | Read Wi-Fi scan results and connection info. |
| `CHANGE_WIFI_STATE` | Request Wi-Fi scans. |
| `ACCESS_FINE_LOCATION` | Android requires it for Wi-Fi scan results on Android 10+; location services must also be on. No location is stored or sent. |
| `INTERNET` | Android requires it for any socket, including LAN-only connect checks, banner reads, DNS/HTTP/TLS router checks in authorized reconnaissance. The app has no server and sends nothing to the Internet; the only DNS query is one A-record lookup to the network's configured resolver during a user-started audit. |
| `ACCESS_NETWORK_STATE` | Read link properties (addresses, gateway, DNS). |
| `CHANGE_WIFI_MULTICAST_STATE` | Receive SSDP/UPnP discovery replies during authorized reconnaissance. |

## Android limitations (stated honestly)

- Wi-Fi scans are throttled by Android; cached results may be shown.
- MAC addresses of other devices are usually unavailable on modern Android;
  the app shows them only when genuinely readable (ARP cache) and never
  fabricates them.
- No monitor mode, packet injection, or root-only features are promised or
  implemented.
- Active checks run only on the connected RFC1918 subnet, after in-app
  authorization confirmation, with connect timeouts, a concurrency cap,
  and cancellation. Public ranges and oversized subnets are refused.
