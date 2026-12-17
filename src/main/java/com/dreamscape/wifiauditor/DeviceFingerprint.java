package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeSet;

/**
 * Device fingerprint database (parity stage 17; v4.4.0). Pure, offline
 * inference of a host's likely device type from evidence already collected
 * by the authorized reconnaissance: hostname patterns, vendor/OUI name,
 * open-port signatures, greeting banners, SSDP/mDNS service strings and an
 * optional TTL hint. Every classification carries its evidence and a
 * confidence level; it is an inference to verify, never proof of what a
 * device is. Also holds the known-device registry (user name/note, first/
 * last seen) used for new-device alerts. Opens no sockets, sends nothing.
 */
public final class DeviceFingerprint {
    private DeviceFingerprint() {}

    public enum Type {
        ROUTER, PRINTER, CAMERA, NAS, TV_MEDIA, PHONE_TABLET, COMPUTER,
        GAME_CONSOLE, SMART_HOME, SERVER, UNKNOWN;

        public String label(boolean arabic) {
            switch (this) {
                case ROUTER: return arabic ? "راوتر/نقطة وصول" : "Router/AP";
                case PRINTER: return arabic ? "طابعة" : "Printer";
                case CAMERA: return arabic ? "كاميرا" : "Camera";
                case NAS: return arabic ? "تخزين شبكي NAS" : "NAS storage";
                case TV_MEDIA: return arabic ? "تلفزيون/وسائط" : "TV/media";
                case PHONE_TABLET: return arabic ? "هاتف/تابلت" : "Phone/tablet";
                case COMPUTER: return arabic ? "كمبيوتر" : "Computer";
                case GAME_CONSOLE: return arabic ? "جهاز ألعاب" : "Game console";
                case SMART_HOME: return arabic ? "جهاز ذكي IoT" : "Smart/IoT device";
                case SERVER: return arabic ? "خادم" : "Server";
                default: return arabic ? "غير معروف" : "Unknown";
            }
        }

        /** Defensive recommendation per type; empty for UNKNOWN. */
        public String advice(boolean arabic) {
            switch (this) {
                case ROUTER: return arabic
                        ? "حدّث الفيرموير، غيّر كلمة مرور الإدارة، وعطّل WPS والإدارة عن بُعد."
                        : "Update firmware, change the admin password, disable WPS and remote management.";
                case PRINTER: return arabic
                        ? "قيّد الطابعة على شبكة الضيوف أو عطّل خدماتها غير المستخدمة وحدّثها."
                        : "Restrict the printer to a guest segment or disable unused services and update it.";
                case CAMERA: return arabic
                        ? "غيّر كلمة المرور الافتراضية، عطّل RTSP/الوصول السحابي غير اللازم، واعزلها في VLAN."
                        : "Change the default password, disable unneeded RTSP/cloud access, isolate it in a VLAN.";
                case NAS: return arabic
                        ? "فعّل التحديثات والنسخ الاحتياطي، وعطّل الوصول من الإنترنت إن لم يكن لازمًا."
                        : "Enable updates and backups; disable Internet access unless required.";
                case TV_MEDIA: return arabic
                        ? "حدّث النظام وعطّل الميكروفون/الكاميرا والتتبع إن وُجدت."
                        : "Update the system; disable microphone/camera/tracking if present.";
                case PHONE_TABLET: return arabic
                        ? "حدّث النظام والتطبيقات وفعّل قفل الشاشة."
                        : "Keep OS/apps updated and use a screen lock.";
                case COMPUTER: return arabic
                        ? "فعّل الجدار الناري والتحديثات ومضاد الفيروسات."
                        : "Keep firewall, updates and antivirus on.";
                case GAME_CONSOLE: return arabic
                        ? "حدّث النظام وراجع أذونات الحساب والخصوصية."
                        : "Update the system and review account/privacy settings.";
                case SMART_HOME: return arabic
                        ? "اعزله على شبكة ضيوف، حدّثه، وعطّل الوصول السحابي غير اللازم."
                        : "Isolate it on a guest network, update it, disable unneeded cloud access.";
                case SERVER: return arabic
                        ? "قيّد الخدمات المكشوفة وراجع التحديثات والنسخ الاحتياطي."
                        : "Restrict exposed services; review updates and backups.";
                default: return "";
            }
        }
    }

    /** Evidence about one observed host; all fields optional except ip. */
    public static final class Evidence {
        public final String ip;
        public String mac = "";
        public String hostname = "";
        public String vendor = "";
        public boolean gateway;
        public boolean self;
        public int ttl = -1; // -1 = not observed
        public final TreeSet<Integer> openPorts = new TreeSet<>();
        public final List<String> banners = new ArrayList<>();
        public final List<String> services = new ArrayList<>(); // SSDP/mDNS strings

        public Evidence(String ip) { this.ip = ip == null ? "" : ip; }
    }

    public static final class Result {
        public String ip = "";
        public Type type = Type.UNKNOWN;
        public int score;
        public String confidence = "NONE"; // NONE/LOW/MEDIUM/HIGH
        public String osHint = "";         // "", "windows-like", "unix-like", "network-device-like"
        public final List<String> evidence = new ArrayList<>();
    }

    private static final class Scorer {
        final Map<Type, Integer> scores = new LinkedHashMap<>();
        final Map<Type, List<String>> why = new LinkedHashMap<>();
        void add(Type t, int pts, String reason) {
            Integer cur = scores.get(t);
            scores.put(t, (cur == null ? 0 : cur) + pts);
            List<String> list = why.get(t);
            if (list == null) { list = new ArrayList<>(); why.put(t, list); }
            if (!list.contains(reason)) list.add(reason);
        }
    }

    private static boolean has(String hay, String... needles) {
        for (String n : needles) if (hay.contains(n)) return true;
        return false;
    }

    public static Result classify(Evidence e) {
        Result r = new Result();
        if (e == null) return r;
        r.ip = e.ip;
        Scorer s = new Scorer();
        String host = e.hostname == null ? "" : e.hostname.toLowerCase(Locale.US);
        String vendor = e.vendor == null ? "" : e.vendor.toLowerCase(Locale.US);
        StringBuilder blob = new StringBuilder();
        for (String b : e.banners) if (b != null) blob.append(b.toLowerCase(Locale.US)).append('\n');
        for (String v : e.services) if (v != null) blob.append(v.toLowerCase(Locale.US)).append('\n');
        String text = blob.toString();

        if (e.gateway) s.add(Type.ROUTER, 55, "is-gateway");
        if (e.self) s.add(Type.PHONE_TABLET, 55, "is-this-device");

        // Hostname patterns (DHCP/mDNS names are strong but user-settable).
        if (has(host, "printer", "epson", "canon", "brother", "officejet", "laserjet", "deskjet"))
            s.add(Type.PRINTER, 45, "hostname-printer");
        if (has(host, "camera", "ipcam", "hikvision", "dahua", "nvr", "dvr"))
            s.add(Type.CAMERA, 45, "hostname-camera");
        if (has(host, "nas", "synology", "diskstation", "qnap", "truenas"))
            s.add(Type.NAS, 45, "hostname-nas");
        if (has(host, "bravia", "roku", "chromecast", "firetv", "fire-tv", "appletv",
                "apple-tv", "androidtv", "android-tv", "smarttv", "smart-tv", "-tv", "tv-"))
            s.add(Type.TV_MEDIA, 45, "hostname-tv");
        if (has(host, "iphone", "ipad", "galaxy", "pixel", "redmi", "android", "phone"))
            s.add(Type.PHONE_TABLET, 40, "hostname-phone");
        if (has(host, "desktop", "laptop", "macbook", "imac", "thinkpad", "notebook"))
            s.add(Type.COMPUTER, 40, "hostname-computer");
        if (has(host, "ps4", "ps5", "playstation", "xbox", "nintendo", "switch"))
            s.add(Type.GAME_CONSOLE, 45, "hostname-console");
        if (has(host, "echo", "alexa", "google-home", "nest", "tuya", "smartplug",
                "smart-plug", "bulb", "thermostat", "sonoff", "shelly"))
            s.add(Type.SMART_HOME, 40, "hostname-smart-home");
        if (has(host, "router", "gateway", "tplink", "tp-link", "openwrt", "mikrotik"))
            s.add(Type.ROUTER, 40, "hostname-router");
        if (has(host, "server", "ubuntu", "debian", "raspberrypi", "raspberry"))
            s.add(Type.SERVER, 30, "hostname-server");

        // Vendor/OUI name (weak alone: big vendors make many device kinds).
        if (has(vendor, "hikvision", "dahua", "axis communications"))
            s.add(Type.CAMERA, 35, "vendor-camera");
        if (has(vendor, "synology", "qnap", "western digital", "seagate"))
            s.add(Type.NAS, 30, "vendor-nas");
        if (has(vendor, "epson", "brother", "lexmark", "kyocera", "ricoh"))
            s.add(Type.PRINTER, 30, "vendor-printer");
        if (has(vendor, "roku", "vizio", "tcl", "hisense"))
            s.add(Type.TV_MEDIA, 30, "vendor-tv");
        if (has(vendor, "nintendo", "sony interactive"))
            s.add(Type.GAME_CONSOLE, 30, "vendor-console");
        if (has(vendor, "tp-link", "netgear", "ubiquiti", "mikrotik", "zyxel",
                "fiberhome", "zte", "d-link", "asus"))
            s.add(Type.ROUTER, 22, "vendor-network");
        if (has(vendor, "apple", "samsung", "xiaomi", "oppo", "vivo", "oneplus", "google"))
            s.add(Type.PHONE_TABLET, 14, "vendor-phone-maker");

        // Open-port signatures (port labels are guesses without a banner).
        for (Integer p : e.openPorts) {
            if (p == null) continue;
            switch (p) {
                case 9100: case 631: case 515:
                    s.add(Type.PRINTER, 40, "port-printer-" + p); break;
                case 554: case 8554:
                    s.add(Type.CAMERA, 35, "port-rtsp-" + p); break;
                case 5000: case 5001:
                    s.add(Type.NAS, 25, "port-nas-admin-" + p); break;
                case 8008: case 8009: case 8060: case 7000:
                    s.add(Type.TV_MEDIA, 30, "port-cast-" + p); break;
                case 32400:
                    s.add(Type.TV_MEDIA, 25, "port-plex"); break;
                case 1883: case 8883:
                    s.add(Type.SMART_HOME, 25, "port-mqtt-" + p); break;
                case 3389: case 5900:
                    s.add(Type.COMPUTER, 30, "port-remote-desktop-" + p); break;
                case 62078:
                    s.add(Type.PHONE_TABLET, 35, "port-ios-sync"); break;
                case 548:
                    s.add(Type.COMPUTER, 20, "port-afp"); break;
                case 2049:
                    s.add(Type.NAS, 18, "port-nfs"); break;
                case 445:
                    s.add(Type.COMPUTER, 12, "port-smb");
                    s.add(Type.NAS, 12, "port-smb"); break;
                case 3306: case 5432: case 27017: case 6379:
                    s.add(Type.SERVER, 25, "port-database-" + p); break;
                case 22:
                    s.add(Type.COMPUTER, 10, "port-ssh");
                    s.add(Type.SERVER, 10, "port-ssh"); break;
                default: break;
            }
        }
        if (e.openPorts.contains(53) && (e.openPorts.contains(80) || e.openPorts.contains(443)))
            s.add(Type.ROUTER, 20, "ports-dns+web-admin");

        // Banner / SSDP / mDNS service strings.
        if (has(text, "_ipp._tcp", "_printer._tcp", "ipp"))
            s.add(Type.PRINTER, 40, "service-ipp");
        if (has(text, "_googlecast", "chromecast", "dial"))
            s.add(Type.TV_MEDIA, 35, "service-cast");
        if (has(text, "_airplay", "airtunes"))
            s.add(Type.TV_MEDIA, 25, "service-airplay");
        if (has(text, "hikvision", "dahua", "ip camera", "network camera"))
            s.add(Type.CAMERA, 40, "banner-camera");
        if (has(text, "synology", "diskstation", "qnap"))
            s.add(Type.NAS, 40, "banner-nas");
        if (has(text, "openwrt", "routeros", "dd-wrt", "internet gateway", "upnp:rootdevice"))
            s.add(Type.ROUTER, 30, "banner-router");
        if (has(text, "plex media server", "jellyfin", "emby"))
            s.add(Type.TV_MEDIA, 30, "banner-media-server");
        if (has(text, "windows", "microsoft"))
            s.add(Type.COMPUTER, 20, "banner-windows");
        if (has(text, "android"))
            s.add(Type.PHONE_TABLET, 15, "banner-android");

        // TTL is only an OS-family hint (initial TTL minus hops is unknowable).
        if (e.ttl >= 110 && e.ttl <= 128) {
            r.osHint = "windows-like";
            s.add(Type.COMPUTER, 10, "ttl-windows-like");
        } else if (e.ttl >= 200 && e.ttl <= 255) {
            r.osHint = "network-device-like";
            s.add(Type.ROUTER, 10, "ttl-network-device-like");
        } else if (e.ttl >= 50 && e.ttl <= 64) {
            r.osHint = "unix-like";
        }

        Type best = Type.UNKNOWN;
        int bestScore = 0, second = 0;
        for (Map.Entry<Type, Integer> en : s.scores.entrySet()) {
            int v = en.getValue();
            if (v > bestScore) { second = bestScore; bestScore = v; best = en.getKey(); }
            else if (v > second) { second = v; }
        }
        if (bestScore < 15) return r; // UNKNOWN, no evidence claimed
        r.type = best;
        r.score = Math.min(100, bestScore);
        List<String> why = s.why.get(best);
        if (why != null) r.evidence.addAll(why);
        if (bestScore >= 60 && bestScore - second >= 20) r.confidence = "HIGH";
        else if (bestScore >= 35) r.confidence = "MEDIUM";
        else r.confidence = "LOW";
        return r;
    }

    public static Map<Type, Integer> summary(List<Result> results) {
        Map<Type, Integer> out = new LinkedHashMap<>();
        if (results != null) for (Result r : results) {
            if (r == null) continue;
            Integer cur = out.get(r.type);
            out.put(r.type, (cur == null ? 0 : cur) + 1);
        }
        return out;
    }

    // ---------- Known-device registry ----------

    public static final class Known {
        public String key = "";
        public String name = "";   // user-chosen name
        public String note = "";   // user note
        public String type = "";   // last inferred type name
        public long firstSeen;
        public long lastSeen;
    }

    /**
     * Stable registry key: normalized MAC when genuinely readable and not
     * locally administered (randomized MACs change), else IP+hostname,
     * which is weaker and labelled as such by the "ip:" prefix.
     */
    public static String deviceKey(Evidence e) {
        if (e == null) return "";
        String mac = e.mac == null ? "" : e.mac.replace(":", "").replace("-", "")
                .trim().toUpperCase(Locale.US);
        if (mac.length() == 12) {
            try {
                int first = Integer.parseInt(mac.substring(0, 2), 16);
                if ((first & 0x02) == 0 && !mac.equals("000000000000"))
                    return "mac:" + mac;
            } catch (NumberFormatException ignored) {
                // fall through to the weaker key
            }
        }
        String host = e.hostname == null ? "" : e.hostname.trim().toLowerCase(Locale.US);
        return "ip:" + e.ip + (host.isEmpty() ? "" : "|" + host);
    }

    private static String esc(String v) {
        if (v == null) return "";
        return v.replace("%", "%25").replace("|", "%7C")
                .replace("\n", "%0A").replace("\r", "%0D");
    }

    private static String unesc(String v) {
        return v.replace("%0D", "\r").replace("%0A", "\n")
                .replace("%7C", "|").replace("%25", "%");
    }

    /** One device per line: key|name|note|type|firstSeen|lastSeen (escaped). */
    public static String encodeRegistry(List<Known> devices) {
        StringBuilder b = new StringBuilder();
        if (devices != null) for (Known k : devices) {
            if (k == null || k.key == null || k.key.isEmpty()) continue;
            if (b.length() > 0) b.append('\n');
            b.append(esc(k.key)).append('|').append(esc(k.name)).append('|')
                    .append(esc(k.note)).append('|').append(esc(k.type)).append('|')
                    .append(k.firstSeen).append('|').append(k.lastSeen);
        }
        return b.toString();
    }

    /** Tolerant decode: malformed lines are skipped, never crash. */
    public static List<Known> decodeRegistry(String stored) {
        List<Known> out = new ArrayList<>();
        if (stored == null || stored.trim().isEmpty()) return out;
        for (String line : stored.split("\n")) {
            String[] f = line.split("\\|", -1);
            if (f.length != 6) continue;
            Known k = new Known();
            k.key = unesc(f[0]);
            if (k.key.isEmpty()) continue;
            k.name = unesc(f[1]);
            k.note = unesc(f[2]);
            k.type = unesc(f[3]);
            try {
                k.firstSeen = Long.parseLong(f[4].trim());
                k.lastSeen = Long.parseLong(f[5].trim());
            } catch (NumberFormatException e) {
                continue;
            }
            out.add(k);
        }
        return out;
    }

    public static final class Merge {
        public final List<Known> registry = new ArrayList<>();
        public final List<String> newKeys = new ArrayList<>(); // first time seen
    }

    /**
     * Merges observed hosts into the registry: known devices keep their
     * user name/note and first-seen time, last-seen and inferred type are
     * refreshed, and genuinely new keys are reported for the alert.
     */
    public static Merge mergeRegistry(List<Known> existing, List<Evidence> observed,
                                      long nowMs) {
        Merge m = new Merge();
        Map<String, Known> byKey = new LinkedHashMap<>();
        if (existing != null) for (Known k : existing) {
            if (k != null && k.key != null && !k.key.isEmpty()) byKey.put(k.key, k);
        }
        if (observed != null) for (Evidence e : observed) {
            if (e == null) continue;
            String key = deviceKey(e);
            if (key.isEmpty() || key.equals("ip:")) continue;
            Known k = byKey.get(key);
            if (k == null) {
                k = new Known();
                k.key = key;
                k.firstSeen = nowMs;
                byKey.put(key, k);
                m.newKeys.add(key);
            }
            k.lastSeen = nowMs;
            k.type = classify(e).type.name();
        }
        m.registry.addAll(byKey.values());
        return m;
    }

    /** Sets a user name/note for a registry key; returns false if absent. */
    public static boolean rename(List<Known> registry, String key,
                                 String name, String note) {
        if (registry == null || key == null) return false;
        for (Known k : registry) {
            if (k != null && key.equals(k.key)) {
                if (name != null) k.name = name.trim();
                if (note != null) k.note = note.trim();
                return true;
            }
        }
        return false;
    }

    public static String reportSection(List<Evidence> hosts, boolean arabic) {
        StringBuilder b = new StringBuilder();
        b.append(arabic ? "\nبصمة الأجهزة (استنتاج من الأدلة، ليس إثباتًا):\n"
                : "\nDevice fingerprints (inferred from evidence, not proof):\n");
        if (hosts == null || hosts.isEmpty()) {
            b.append(arabic ? "لا أجهزة مرصودة بعد.\n" : "No hosts observed yet.\n");
            return b.toString();
        }
        List<Result> results = new ArrayList<>();
        for (Evidence e : hosts) {
            if (e == null) continue;
            Result r = classify(e);
            results.add(r);
            b.append("- ").append(r.ip).append(": ").append(r.type.label(arabic))
                    .append(" (").append(r.confidence).append(' ').append(r.score).append(")");
            if (!r.evidence.isEmpty()) b.append(' ').append(r.evidence);
            if (!r.osHint.isEmpty()) b.append(" os=").append(r.osHint);
            String advice = r.type.advice(arabic);
            if (!advice.isEmpty()) b.append("\n  ").append(advice);
            b.append('\n');
        }
        b.append(arabic ? "الملخص: " : "Summary: ").append(summary(results)).append('\n');
        b.append(arabic
                ? "حدود: النوع مستنتج من الاسم/الشركة/المنافذ/البانر؛ المنفذ وحده تخمين، وMAC العشوائي يتغير.\n"
                : "Limits: type is inferred from hostname/vendor/ports/banner; a port alone is a guess, and randomized MACs change.\n");
        return b.toString();
    }
}
