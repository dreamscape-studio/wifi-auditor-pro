package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Active-testing depth (roadmap stage: firewall exposure, segmentation,
 * DNS manipulation tests; v4.3.0). Pure analysis of evidence already
 * collected by the authorized, connect-only reconnaissance and the
 * configured-resolver DNS checks — this class opens no sockets, sends no
 * credentials and proves nothing about the WAN side: LAN-visible exposure
 * is reported as LAN-visible only, segmentation is assessed from one
 * vantage point (absence of a path cannot be proven from here), and DNS
 * anomalies are labelled indicators to verify, not proof of manipulation.
 */
public final class ActiveTestingIntel {
    private ActiveTestingIntel() {}

    // ---------- Inputs (decoupled from recon types for testing) ----------

    public static final class HostExposure {
        public final String ip;
        public final boolean gateway;
        public final boolean self;
        public final TreeSet<Integer> openPorts = new TreeSet<>();

        public HostExposure(String ip, boolean gateway, boolean self, Iterable<Integer> ports) {
            this.ip = ip == null ? "" : ip;
            this.gateway = gateway;
            this.self = self;
            if (ports != null) for (Integer p : ports) if (p != null) openPorts.add(p);
        }
    }

    public static final class DnsObservation {
        public final String server;
        public final String hostname;
        public final boolean answered;
        public final int rcode; // 0 = NOERROR, 3 = NXDOMAIN, -1 = no answer
        public final boolean recursionAvailable;
        public final List<String> addresses = new ArrayList<>();
        /** True when the queried name is known not to exist (NXDOMAIN probe). */
        public final boolean expectNxdomain;

        public DnsObservation(String server, String hostname, boolean answered, int rcode,
                              boolean recursionAvailable, List<String> addresses,
                              boolean expectNxdomain) {
            this.server = server == null ? "" : server;
            this.hostname = hostname == null ? "" : hostname;
            this.answered = answered;
            this.rcode = rcode;
            this.recursionAvailable = recursionAvailable;
            if (addresses != null) this.addresses.addAll(addresses);
            this.expectNxdomain = expectNxdomain;
        }
    }

    // ---------- Firewall / service exposure ----------

    public enum Category { MANAGEMENT, FILE_SHARING, DATABASE, IOT_MEDIA, WEB_ADMIN, OTHER }

    /** Port → category. Labels are by port number only, never proof of service. */
    public static Category categoryOf(int port) {
        switch (port) {
            case 22: case 23: case 3389: case 5900: case 8291: case 161:
                return Category.MANAGEMENT;
            case 139: case 445: case 2049: case 21: case 69:
                return Category.FILE_SHARING;
            case 1433: case 3306: case 5432: case 6379: case 27017: case 9200:
                return Category.DATABASE;
            case 554: case 1883: case 8883: case 9100: case 631: case 8008: case 8009:
                return Category.IOT_MEDIA;
            case 80: case 443: case 8080: case 8443: case 8888:
                return Category.WEB_ADMIN;
            default:
                return Category.OTHER;
        }
    }

    /** Cleartext management/file protocols weigh most; encrypted admin least. */
    static int portWeight(int port) {
        switch (port) {
            case 23: return 30;               // Telnet cleartext
            case 21: return 25;               // FTP cleartext
            case 445: case 139: return 22;    // SMB/NetBIOS
            case 6379: case 27017: return 22; // Redis/MongoDB often unauthenticated
            case 3389: case 5900: return 20;  // RDP/VNC
            case 1433: case 3306: case 5432: case 9200: return 18;
            case 161: return 16;              // SNMP
            case 8291: return 16;             // MikroTik WinBox
            case 2049: return 15;             // NFS
            case 1883: return 14;             // MQTT cleartext
            case 554: return 12;              // RTSP cameras
            case 80: case 8080: case 8888: return 10; // HTTP admin cleartext
            case 22: return 8;                // SSH encrypted
            case 9100: case 631: return 8;    // printer
            case 8883: return 6;              // MQTT TLS
            case 443: case 8443: return 4;    // HTTPS admin
            default: return 5;
        }
    }

    public static final class Exposure {
        public String ip = "";
        public boolean gateway;
        public int score;                 // 0..100, LAN-visible exposure
        public String level = "NONE";     // NONE/LOW/MEDIUM/HIGH/CRITICAL
        public final Map<Category, List<Integer>> byCategory = new LinkedHashMap<>();
        public boolean cleartextManagement;
    }

    public static Exposure exposureOf(HostExposure host) {
        Exposure e = new Exposure();
        if (host == null) return e;
        e.ip = host.ip;
        e.gateway = host.gateway;
        int raw = 0;
        for (int port : host.openPorts) {
            raw += portWeight(port);
            Category c = categoryOf(port);
            List<Integer> list = e.byCategory.get(c);
            if (list == null) { list = new ArrayList<>(); e.byCategory.put(c, list); }
            list.add(port);
            if (port == 23 || port == 21 || port == 80 || port == 8080) {
                e.cleartextManagement = true;
            }
        }
        if (host.gateway && raw > 0) raw += 10; // gateway compromise hurts most
        e.score = Math.min(100, raw);
        e.level = e.score == 0 ? "NONE" : e.score < 15 ? "LOW" : e.score < 35 ? "MEDIUM"
                : e.score < 60 ? "HIGH" : "CRITICAL";
        return e;
    }

    /** All hosts ranked by LAN-visible exposure, worst first. Self excluded. */
    public static List<Exposure> rankExposure(List<HostExposure> hosts) {
        List<Exposure> out = new ArrayList<>();
        if (hosts == null) return out;
        for (HostExposure h : hosts) {
            if (h == null || h.self) continue;
            out.add(exposureOf(h));
        }
        Collections.sort(out, (a, b) -> Integer.compare(b.score, a.score));
        return out;
    }

    // ---------- Segmentation assessment (single vantage point) ----------

    public static final class Segmentation {
        public int hostCount;
        public int subnet24Count;
        public boolean flatNetwork;          // everything in one /24
        public boolean sensitiveWithIot;     // DB/file host shares /24 with IoT host
        public boolean gatewayCleartextAdmin;
        public final List<String> notes = new ArrayList<>(); // English keys, UI localizes
    }

    private static String subnet24(String ip) {
        long v = NetworkRecon.parseIp(ip);
        if (v < 0) return "";
        return NetworkRecon.ipToString(v & 0xffffff00L) + "/24";
    }

    private static boolean hasCategory(HostExposure h, Category c) {
        for (int p : h.openPorts) if (categoryOf(p) == c) return true;
        return false;
    }

    public static Segmentation assessSegmentation(List<HostExposure> hosts) {
        Segmentation s = new Segmentation();
        if (hosts == null) return s;
        Set<String> subnets = new HashSet<>();
        Map<String, Boolean> sensitiveBySubnet = new LinkedHashMap<>();
        Map<String, Boolean> iotBySubnet = new LinkedHashMap<>();
        for (HostExposure h : hosts) {
            if (h == null || h.self) continue;
            s.hostCount++;
            String net = subnet24(h.ip);
            if (!net.isEmpty()) subnets.add(net);
            if (hasCategory(h, Category.DATABASE) || hasCategory(h, Category.FILE_SHARING)) {
                sensitiveBySubnet.put(net, Boolean.TRUE);
            }
            if (hasCategory(h, Category.IOT_MEDIA)) iotBySubnet.put(net, Boolean.TRUE);
            if (h.gateway && (h.openPorts.contains(80) || h.openPorts.contains(8080)
                    || h.openPorts.contains(23))) {
                s.gatewayCleartextAdmin = true;
            }
        }
        s.subnet24Count = subnets.size();
        s.flatNetwork = s.hostCount > 1 && s.subnet24Count <= 1;
        for (String net : sensitiveBySubnet.keySet()) {
            if (iotBySubnet.containsKey(net)) { s.sensitiveWithIot = true; break; }
        }
        if (s.flatNetwork) s.notes.add("flat-network");
        if (s.sensitiveWithIot) s.notes.add("sensitive-with-iot");
        if (s.gatewayCleartextAdmin) s.notes.add("gateway-cleartext-admin");
        if (s.hostCount == 0) s.notes.add("no-hosts-observed");
        return s;
    }

    // ---------- DNS manipulation indicators ----------

    public static final class DnsAssessment {
        public final List<String> indicators = new ArrayList<>(); // keys, UI localizes
        public boolean consistent;
        public int observations;
    }

    private static boolean isPrivateOrSpecial(String ip) {
        long v = NetworkRecon.parseIp(ip);
        if (v < 0) return false;
        if (NetworkRecon.isPrivate(v)) return true;
        long a = (v >> 24) & 0xff;
        return a == 127 || a == 0 || (a == 169 && ((v >> 16) & 0xff) == 254);
    }

    /**
     * Indicators only: a private answer for a public name can be a captive
     * portal or split-horizon DNS; resolver disagreement can be CDN
     * anycast. Nothing here proves manipulation.
     */
    public static DnsAssessment assessDns(List<DnsObservation> observations) {
        DnsAssessment a = new DnsAssessment();
        if (observations == null) return a;
        Map<String, List<DnsObservation>> byName = new LinkedHashMap<>();
        for (DnsObservation o : observations) {
            if (o == null) continue;
            a.observations++;
            if (!o.answered) { addOnce(a.indicators, "resolver-no-answer"); continue; }
            if (o.expectNxdomain) {
                if (o.rcode == 0 && !o.addresses.isEmpty()) {
                    addOnce(a.indicators, "nxdomain-hijack-indicator");
                } else if (o.rcode == 3) {
                    addOnce(a.indicators, "nxdomain-correct");
                }
                continue;
            }
            for (String addr : o.addresses) {
                if (isPrivateOrSpecial(addr)) {
                    addOnce(a.indicators, "private-answer-for-public-name");
                    break;
                }
            }
            if (o.rcode == 0 && o.addresses.isEmpty()) {
                addOnce(a.indicators, "empty-answer");
            }
            List<DnsObservation> list = byName.get(o.hostname);
            if (list == null) { list = new ArrayList<>(); byName.put(o.hostname, list); }
            list.add(o);
        }
        for (List<DnsObservation> same : byName.values()) {
            if (same.size() < 2) continue;
            Set<String> first = new HashSet<>(same.get(0).addresses);
            for (int i = 1; i < same.size(); i++) {
                Set<String> other = new HashSet<>(same.get(i).addresses);
                if (!first.isEmpty() && !other.isEmpty()
                        && Collections.disjoint(first, other)) {
                    addOnce(a.indicators, "resolver-disagreement");
                }
            }
        }
        a.consistent = a.observations > 0
                && !a.indicators.contains("nxdomain-hijack-indicator")
                && !a.indicators.contains("private-answer-for-public-name")
                && !a.indicators.contains("resolver-disagreement");
        return a;
    }

    private static void addOnce(List<String> list, String key) {
        if (!list.contains(key)) list.add(key);
    }

    // ---------- Report ----------

    public static String reportSection(List<HostExposure> hosts,
                                       List<DnsObservation> dns, boolean arabic) {
        StringBuilder b = new StringBuilder();
        b.append("\n").append(arabic
                ? "الاختبار النشط المعمق (تعرض/تجزئة/DNS):\n"
                : "Active-testing depth (exposure/segmentation/DNS):\n");
        List<Exposure> ranked = rankExposure(hosts);
        if (ranked.isEmpty()) {
            b.append(arabic ? "• لا أجهزة مرصودة بعد؛ شغّل الاستطلاع المصرح به أولًا.\n"
                    : "• No hosts observed yet; run the authorized reconnaissance first.\n");
        } else {
            for (Exposure e : ranked) {
                if (e.score == 0) continue;
                b.append("• ").append(e.ip).append(e.gateway ? " (gateway)" : "")
                        .append(" exposure ").append(e.score).append("/100 ").append(e.level)
                        .append(" ").append(e.byCategory.keySet()).append("\n");
            }
            Segmentation s = assessSegmentation(hosts);
            b.append(arabic
                    ? "• التجزئة: " + s.hostCount + " جهاز في " + s.subnet24Count
                            + " شبكة /24" + (s.flatNetwork ? " — شبكة مسطحة واحدة" : "")
                            + (s.sensitiveWithIot
                                ? " — أجهزة حساسة (ملفات/قواعد بيانات) تشارك الشبكة مع IoT" : "")
                            + "\n"
                    : "• Segmentation: " + s.hostCount + " hosts in " + s.subnet24Count
                            + " /24 subnet(s)" + (s.flatNetwork ? " — one flat network" : "")
                            + (s.sensitiveWithIot
                                ? " — sensitive (file/database) hosts share a subnet with IoT" : "")
                            + "\n");
        }
        DnsAssessment d = assessDns(dns);
        if (d.observations == 0) {
            b.append(arabic ? "• DNS: لا ملاحظات بعد.\n" : "• DNS: no observations yet.\n");
        } else {
            b.append(arabic ? "• مؤشرات DNS: " : "• DNS indicators: ")
                    .append(d.indicators.isEmpty() ? "none" : d.indicators.toString())
                    .append("\n");
        }
        b.append(arabic
                ? "حدود: التعرض مرئي من الشبكة المحلية فقط ولا يثبت الانكشاف على الإنترنت؛ التجزئة تُقيَّم من نقطة واحدة ولا يمكن إثبات العزل منها؛ مؤشرات DNS تحتاج تحققًا (بوابة أسيرة/CDN قد تفسّرها) وليست إثبات تلاعب.\n"
                : "Limits: exposure is LAN-visible only and does not prove Internet exposure; segmentation is assessed from one vantage point and isolation cannot be proven from here; DNS indicators need verification (captive portal/CDN can explain them) and are not proof of manipulation.\n");
        return b.toString();
    }
}
