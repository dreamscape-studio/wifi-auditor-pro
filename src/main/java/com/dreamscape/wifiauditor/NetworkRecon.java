package com.dreamscape.wifiauditor;

import java.io.BufferedReader;
import java.io.FileReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Active reconnaissance and vulnerability assessment for the network the
 * phone is currently connected to, intended only for networks the user owns
 * or is explicitly authorized to test.
 *
 * Hard limits by design:
 * - RFC1918 private subnets only; public ranges are refused.
 * - TCP connect checks only: no data is sent to scanned services, no login
 *   attempts, no credential guessing, no exploitation, no deauthentication.
 * - UPnP check is a standard SSDP M-SEARCH discovery request.
 * - Subnet size is capped so a scan stays small and rate-limited.
 */
public final class NetworkRecon {
    private NetworkRecon() {}

    public static final int MAX_HOSTS = 1022;
    private static final int CONNECT_TIMEOUT_MS = 300;
    private static final int THREADS = 48;

    /** Ports checked on every live host (service identification by port). */
    public static final int[] SERVICE_PORTS = {
            21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 554, 631, 993, 995,
            1723, 3306, 3389, 5000, 5060, 5432, 5900, 6379, 8000, 8080, 8443,
            9100, 27017, 49152
    };

    public static final int[] QUICK_PORTS = {
            21, 22, 23, 80, 443, 445, 554, 3389, 5000, 8080, 9100
    };

    public static final int[] EXTENDED_PORTS = {
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 389, 443, 445, 515,
            548, 554, 631, 873, 993, 995, 1080, 1433, 1521, 1723, 2049, 2121,
            2375, 3128, 3268, 3306, 3389, 5000, 5060, 5432, 5601, 5900, 5985,
            6379, 7001, 7070, 7547, 8000, 8009, 8080, 8081, 8181, 8443, 8888,
            9000, 9100, 9200, 10000, 11211, 27017, 32400, 34567, 37777, 49152
    };

    /** Ports whose servers greet first; banner read sends nothing. */
    private static final int[] BANNER_PORTS = {21, 22, 25, 110, 143, 3306};

    public static int[] portsForProfile(int profile) {
        if (profile == 0) return QUICK_PORTS;
        if (profile == 2) return EXTENDED_PORTS;
        return SERVICE_PORTS;
    }

    /** Small set used first to decide whether a host answers at all. */
    private static final int[] DISCOVERY_PORTS = {80, 443, 445, 22, 53, 8080, 554, 9100};

    public static final class Host {
        public final String ip;
        public String mac = "";
        public boolean gateway;
        public boolean self;
        public String ssdpServer = "";
        public final TreeSet<Integer> openPorts = new TreeSet<>();
        public final Map<Integer, String> banners = new HashMap<>();

        Host(String ip) { this.ip = ip; }
    }

    public static final class Result {
        public final List<Host> hosts = new ArrayList<>();
        public int scannedAddresses;
        public long durationMs;
        public boolean cancelled;
        public boolean allowlistApplied;
        public boolean upnpAnswered;
        public String subnet = "";
    }

    public interface Progress {
        void onProgress(String phase, int done, int total);
    }

    // ---------- Pure address logic (unit tested) ----------

    public static long parseIp(String ip) {
        if (ip == null) return -1;
        String[] parts = ip.trim().split("\\.");
        if (parts.length != 4) return -1;
        long value = 0;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return -1;
            int octet;
            try { octet = Integer.parseInt(part); } catch (NumberFormatException e) { return -1; }
            if (octet < 0 || octet > 255) return -1;
            value = (value << 8) | octet;
        }
        return value;
    }

    public static String ipToString(long ip) {
        return ((ip >> 24) & 0xff) + "." + ((ip >> 16) & 0xff) + "."
                + ((ip >> 8) & 0xff) + "." + (ip & 0xff);
    }

    /** RFC1918 private ranges only. Public and special ranges are refused. */
    public static boolean isPrivate(long ip) {
        long a = (ip >> 24) & 0xff;
        long b = (ip >> 16) & 0xff;
        if (a == 10) return true;
        if (a == 172 && b >= 16 && b <= 31) return true;
        return a == 192 && b == 168;
    }

    /**
     * Usable host addresses of the subnet containing {@code ip}.
     * Returns an empty list for public addresses, invalid masks, or subnets
     * larger than {@link #MAX_HOSTS} so scans stay bounded.
     */
    public static List<String> hostsInSubnet(long ip, long netmask) {
        List<String> out = new ArrayList<>();
        if (ip < 0 || !isPrivate(ip)) return out;
        if (netmask <= 0 || netmask > 0xffffffffL) return out;
        long inverted = (~netmask) & 0xffffffffL;
        // A valid mask is contiguous ones then contiguous zeros.
        if ((inverted & (inverted + 1)) != 0) return out;
        long hostCount = inverted - 1; // exclude network and broadcast
        if (hostCount < 1 || hostCount > MAX_HOSTS) return out;
        long network = ip & netmask;
        for (long host = network + 1; host < network + inverted; host++) {
            if (isPrivate(host)) out.add(ipToString(host));
        }
        return out;
    }

    public static int prefixLength(long netmask) {
        return Long.bitCount(netmask & 0xffffffffL);
    }

    // ---------- Service identification and risk (unit tested) ----------

    public static String serviceName(int port) {
        switch (port) {
            case 21: return "FTP";
            case 22: return "SSH";
            case 23: return "Telnet";
            case 25: return "SMTP";
            case 53: return "DNS";
            case 80: return "HTTP";
            case 110: return "POP3";
            case 139: return "NetBIOS";
            case 143: return "IMAP";
            case 443: return "HTTPS";
            case 445: return "SMB";
            case 554: return "RTSP (camera/stream)";
            case 631: return "IPP (printer)";
            case 993: return "IMAPS";
            case 995: return "POP3S";
            case 1723: return "PPTP VPN";
            case 3306: return "MySQL";
            case 3389: return "RDP";
            case 5000: return "UPnP";
            case 5060: return "SIP";
            case 5432: return "PostgreSQL";
            case 5900: return "VNC";
            case 6379: return "Redis";
            case 8000: return "HTTP-alt";
            case 8080: return "HTTP-proxy/admin";
            case 8443: return "HTTPS-alt";
            case 9100: return "Printer (JetDirect)";
            case 27017: return "MongoDB";
            case 49152: return "UPnP-alt";
            case 111: return "RPCbind";
            case 135: return "MS-RPC";
            case 389: return "LDAP";
            case 515: return "LPD (printer)";
            case 548: return "AFP";
            case 873: return "rsync";
            case 1080: return "SOCKS proxy";
            case 1433: return "MSSQL";
            case 1521: return "Oracle DB";
            case 2049: return "NFS";
            case 2121: return "FTP-alt";
            case 2375: return "Docker API";
            case 3128: return "HTTP proxy";
            case 3268: return "LDAP GC";
            case 5601: return "Kibana";
            case 5985: return "WinRM";
            case 7001: return "WebLogic";
            case 7070: return "RealServer";
            case 7547: return "TR-069 (ISP management)";
            case 8009: return "AJP";
            case 8081: return "HTTP-alt";
            case 8181: return "HTTP-alt";
            case 8888: return "HTTP-alt";
            case 9000: return "HTTP-alt";
            case 9200: return "Elasticsearch";
            case 10000: return "Webmin";
            case 11211: return "Memcached";
            case 32400: return "Plex";
            case 34567: return "DVR/camera";
            case 37777: return "Dahua DVR";
            default: return "Port " + port;
        }
    }

    /** Null means "informational only, no finding". */
    public static FindingEngine.Severity riskFor(int port, boolean gateway) {
        switch (port) {
            case 23: return FindingEngine.Severity.HIGH;      // Telnet cleartext
            case 21: return FindingEngine.Severity.HIGH;      // FTP cleartext
            case 3306: case 5432: case 6379: case 27017: case 1433: case 1521:
            case 9200: case 11211: case 2375:
                return FindingEngine.Severity.HIGH;           // databases/APIs on LAN
            case 445: case 139: return FindingEngine.Severity.MEDIUM; // SMB/NetBIOS
            case 3389: case 5900: return FindingEngine.Severity.MEDIUM; // RDP/VNC
            case 554: case 34567: case 37777:
                return FindingEngine.Severity.MEDIUM;         // camera/DVR
            case 7547: return FindingEngine.Severity.MEDIUM;  // TR-069
            case 2049: case 873: case 389: case 5985:
                return FindingEngine.Severity.MEDIUM;         // NFS/rsync/LDAP/WinRM
            case 5000: case 49152: return FindingEngine.Severity.MEDIUM; // UPnP
            case 1723: return FindingEngine.Severity.MEDIUM;  // PPTP broken
            case 80: case 8080: case 8000:
                return gateway ? FindingEngine.Severity.MEDIUM : FindingEngine.Severity.LOW;
            case 9100: case 631: return FindingEngine.Severity.LOW;
            case 22: case 53: case 5060: return FindingEngine.Severity.LOW;
            default: return null;
        }
    }

    private static String[] adviceFor(int port) {
        // {titleAr, titleEn, recommendationAr, recommendationEn, cveClass}
        switch (port) {
            case 23: return new String[]{"Telnet مفتوح (نص صريح)", "Telnet open (cleartext)",
                    "عطّل Telnet واستخدم SSH أو واجهة HTTPS فقط.",
                    "Disable Telnet; use SSH or an HTTPS interface only.",
                    "No single CVE — cleartext protocol class"};
            case 21: return new String[]{"FTP مفتوح (نص صريح)", "FTP open (cleartext)",
                    "عطّل FTP واستخدم SFTP/FTPS، أو أغلقه إن لم تحتجه.",
                    "Disable FTP; use SFTP/FTPS, or close it if unused.",
                    "No single CVE — cleartext protocol class"};
            case 3306: case 5432: case 6379: case 27017:
                return new String[]{"قاعدة بيانات مكشوفة على الشبكة", "Database exposed on the LAN",
                        "اربط قاعدة البيانات بـ localhost أو قيّدها بجدار ناري وكلمات مرور قوية.",
                        "Bind the database to localhost or restrict it with a firewall and strong passwords.",
                        "No single CVE — exposed database class"};
            case 445: case 139:
                return new String[]{"مشاركة ملفات SMB/NetBIOS مفتوحة", "SMB/NetBIOS file sharing open",
                        "عطّل SMBv1، وشارك فقط ما يلزم، وحدّث الجهاز.",
                        "Disable SMBv1, share only what is needed, and keep the device updated.",
                        "CVE-2017-0144 (EternalBlue class — not confirmed on this device)"};
            case 3389: case 5900:
                return new String[]{"تحكم عن بُعد مكشوف", "Remote control service exposed",
                        "قيّد RDP/VNC بجدار ناري أو VPN وفعّل كلمات مرور قوية وقفل المحاولات.",
                        "Restrict RDP/VNC behind a firewall or VPN with strong passwords and lockout.",
                        "CVE-2019-0708 (BlueKeep class — not confirmed on this device)"};
            case 554:
                return new String[]{"بث كاميرا RTSP مكشوف", "Camera RTSP stream exposed",
                        "غيّر كلمة مرور الكاميرا الافتراضية وحدّثها، واعزل الكاميرات على شبكة منفصلة إن أمكن.",
                        "Change the camera default password, update it, and isolate cameras on a separate network if possible.",
                        "No single CVE — exposed camera class"};
            case 5000: case 49152:
                return new String[]{"UPnP مفعّل", "UPnP enabled",
                        "عطّل UPnP من الراوتر إن لم تحتجه؛ فهو يفتح منافذ تلقائيًا دون إذنك.",
                        "Disable UPnP on the router if unused; it opens ports automatically without asking.",
                        "CVE-2020-12695 (CallStranger class — not confirmed on this device)"};
            case 1723:
                return new String[]{"PPTP VPN قديم", "Legacy PPTP VPN",
                        "استبدل PPTP بـ WireGuard أو OpenVPN.",
                        "Replace PPTP with WireGuard or OpenVPN.",
                        "No single CVE — PPTP/MS-CHAPv2 broken by design"};
            case 80: case 8080: case 8000:
                return new String[]{"إدارة/خدمة HTTP دون تشفير", "Unencrypted HTTP service/admin",
                        "فضّل HTTPS للإدارة، وغيّر كلمة المرور الافتراضية، ولا تعرض الإدارة للإنترنت.",
                        "Prefer HTTPS for administration, change default passwords, and never expose admin to the Internet.",
                        "No single CVE — cleartext admin class"};
            case 9100: case 631:
                return new String[]{"طابعة مكشوفة على الشبكة", "Printer exposed on the LAN",
                        "حدّث الطابعة وقيّد الطباعة على أجهزتك إن أمكن.",
                        "Update the printer and restrict printing to your devices if possible.",
                        "No single CVE — exposed printer class"};
            default:
                return new String[]{"خدمة مفتوحة تحتاج مراجعة", "Open service to review",
                        "تأكد أن الخدمة محدثة ومحمية بكلمة مرور قوية، وأغلقها إن لم تحتجها.",
                        "Make sure the service is updated and protected by a strong password, or close it if unused.",
                        "No single CVE"};
        }
    }

    /** Findings from recon results. IP evidence is masked when redact is true. */
    public static List<FindingEngine.Finding> findingsFor(List<Host> hosts, boolean redact) {
        List<FindingEngine.Finding> out = new ArrayList<>();
        for (Host host : hosts) {
            for (int port : host.openPorts) {
                FindingEngine.Severity severity = riskFor(port, host.gateway);
                if (severity == null) continue;
                String[] advice = adviceFor(port);
                String who = redact ? "[IP hidden]" : host.ip;
                String evidence = who + ":" + port + " " + serviceName(port)
                        + (host.gateway ? " (gateway)" : "")
                        + (host.mac.isEmpty() || redact ? "" : " • MAC " + host.mac);
                out.add(new FindingEngine.Finding(severity, advice[0], advice[1], evidence,
                        advice[2], advice[3], advice[4]));
            }
            if (!host.ssdpServer.isEmpty()) {
                String who = redact ? "[IP hidden]" : host.ip;
                out.add(new FindingEngine.Finding(FindingEngine.Severity.MEDIUM,
                        "UPnP يرد على اكتشاف SSDP", "UPnP answers SSDP discovery",
                        who + " • SSDP • " + host.ssdpServer,
                        "عطّل UPnP من الراوتر إن لم تحتجه؛ فهو يفتح منافذ تلقائيًا دون إذنك.",
                        "Disable UPnP on the router if unused; it opens ports automatically without asking.",
                        "CVE-2020-12695 (CallStranger class — not confirmed on this device)"));
            }
        }
        Collections.sort(out, new Comparator<FindingEngine.Finding>() {
            @Override public int compare(FindingEngine.Finding a, FindingEngine.Finding b) {
                return a.severity.ordinal() - b.severity.ordinal();
            }
        });
        return out;
    }

    /** Keeps printable ASCII only, capped; banners are untrusted input. */
    public static String sanitizeBanner(String raw) {
        if (raw == null) return "";
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < raw.length() && b.length() < 160; i++) {
            char ch = raw.charAt(i);
            if (ch >= 32 && ch < 127) b.append(ch);
            else if (ch == '\n' || ch == '\r') break;
        }
        return b.toString().trim();
    }

    /**
     * True only when the greeting banner itself supports the identification.
     * Otherwise the service is a port-based guess and must be labelled so.
     */
    public static boolean bannerConfirms(int port, String banner) {
        if (banner == null || banner.isEmpty()) return false;
        String b = banner.toUpperCase(java.util.Locale.US);
        switch (port) {
            case 22: return b.startsWith("SSH-");
            case 21: return b.startsWith("220") && (b.contains("FTP") || b.contains("FILEZILLA")
                    || b.contains("VSFTPD") || b.contains("PROFTPD"));
            case 25: return b.startsWith("220") && (b.contains("SMTP") || b.contains("ESMTP")
                    || b.contains("MAIL"));
            case 110: return b.startsWith("+OK");
            case 143: return b.startsWith("* OK") && b.contains("IMAP");
            case 3306: return b.contains("MYSQL") || b.contains("MARIADB");
            default: return false;
        }
    }

    /** Stable device key for new/missing tracking: MAC when known, else IP. */
    public static String deviceKey(Host host) {
        return host.mac.isEmpty() ? "ip:" + host.ip : "mac:" + host.mac;
    }

    /** Returns {newKeys, missingKeys} versus the previously stored keys. */
    public static List<List<String>> deviceDiff(java.util.Set<String> previous,
                                                List<Host> current) {
        java.util.Set<String> now = new java.util.HashSet<>();
        for (Host host : current) now.add(deviceKey(host));
        List<String> added = new ArrayList<>();
        List<String> missing = new ArrayList<>();
        for (String key : now) if (!previous.contains(key)) added.add(key);
        for (String key : previous) if (!now.contains(key)) missing.add(key);
        Collections.sort(added);
        Collections.sort(missing);
        List<List<String>> out = new ArrayList<>();
        out.add(added);
        out.add(missing);
        return out;
    }

    /** IPv6 address classification from its text form. Display/assessment only. */
    public static String classifyIpv6(String address) {
        if (address == null) return "INVALID";
        String a = address.trim().toLowerCase(java.util.Locale.US);
        int zone = a.indexOf('%');
        if (zone >= 0) a = a.substring(0, zone);
        if (!a.contains(":")) return "INVALID";
        if (a.equals("::1")) return "LOOPBACK";
        if (a.equals("::")) return "UNSPECIFIED";
        String first = a.startsWith(":") ? "" : a.split(":")[0];
        int head;
        try {
            head = first.isEmpty() ? 0 : Integer.parseInt(first, 16);
        } catch (NumberFormatException e) {
            return "INVALID";
        }
        if (head >= 0xfe80 && head <= 0xfebf) return "LINK_LOCAL";
        if (head >= 0xfc00 && head <= 0xfdff) return "ULA";
        if (head >= 0xff00) return "MULTICAST";
        if (head >= 0x2000 && head <= 0x3fff) return "GLOBAL";
        return "OTHER";
    }

    public static boolean hasGlobalIpv6(java.util.List<String> addresses) {
        if (addresses == null) return false;
        for (String address : addresses) {
            if ("GLOBAL".equals(classifyIpv6(address))) return true;
        }
        return false;
    }

    // ---------- Parsers (unit tested) ----------

    /** Parses /proc/net/arp content into ip -> mac, skipping incomplete rows. */
    public static Map<String, String> parseArp(String content) {
        Map<String, String> out = new HashMap<>();
        if (content == null) return out;
        for (String line : content.split("\\n")) {
            String[] cols = line.trim().split("\\s+");
            if (cols.length < 4 || parseIp(cols[0]) < 0) continue;
            String mac = cols[3].toUpperCase();
            if (mac.matches("([0-9A-F]{2}:){5}[0-9A-F]{2}")
                    && !"00:00:00:00:00:00".equals(mac)) {
                out.put(cols[0], mac);
            }
        }
        return out;
    }

    /** Extracts the SERVER header from an SSDP response, or "" if none. */
    public static String parseSsdpServer(String response) {
        if (response == null) return "";
        for (String line : response.split("\\r?\\n")) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase("SERVER")) {
                return line.substring(colon + 1).trim();
            }
        }
        return "";
    }

    public static String reportSection(Result result, boolean arabic, boolean redact) {
        StringBuilder b = new StringBuilder();
        b.append("\n").append(arabic ? "استطلاع الشبكة المصرح بها" : "Authorized network reconnaissance")
                .append(": ").append(redact ? "[subnet hidden]" : result.subnet)
                .append(" • ").append(result.hosts.size())
                .append(arabic ? " جهاز يرد" : " responding hosts")
                .append(" • ").append(result.scannedAddresses)
                .append(arabic ? " عنوان تم فحصه" : " addresses checked")
                .append(" • ").append(result.durationMs / 1000).append("s")
                .append(result.cancelled ? (arabic ? " • أُلغي" : " • cancelled") : "")
                .append("\n");
        for (Host host : result.hosts) {
            b.append("• ").append(redact ? "[IP hidden]" : host.ip);
            if (host.gateway) b.append(arabic ? " (البوابة)" : " (gateway)");
            if (host.self) b.append(arabic ? " (هذا الجهاز)" : " (this device)");
            if (!host.mac.isEmpty() && !redact) b.append(" • ").append(host.mac);
            if (!host.openPorts.isEmpty()) {
                b.append(" • ");
                boolean first = true;
                for (int port : host.openPorts) {
                    if (!first) b.append(", ");
                    first = false;
                    b.append(port).append("/").append(serviceName(port));
                }
            }
            for (Map.Entry<Integer, String> e : host.banners.entrySet()) {
                b.append(" • banner ").append(e.getKey()).append(": ").append(e.getValue())
                        .append(bannerConfirms(e.getKey(), e.getValue())
                                ? (arabic ? " (مؤكد)" : " (confirmed)")
                                : (arabic ? " (غير مؤكد)" : " (unconfirmed)"));
            }
            if (!host.ssdpServer.isEmpty()) b.append(" • SSDP: ").append(host.ssdpServer);
            b.append("\n");
        }
        return b.toString();
    }

    private static String jsonString(String value) {
        if (value == null) return "\"\"";
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (ch < 32 || ch == '\u2028' || ch == '\u2029') {
                        b.append(String.format("\\u%04x", (int) ch));
                    } else {
                        b.append(ch);
                    }
            }
        }
        return b.append('"').toString();
    }

    /** Machine-readable recon export with scope, hosts, and findings. */
    public static String toJson(Result result, List<FindingEngine.Finding> findings,
                                String generatedAt, boolean redact) {
        StringBuilder b = new StringBuilder();
        b.append("{\n  \"app\": \"WiFi Auditor Pro\",\n  \"generatedAt\": ")
                .append(jsonString(generatedAt))
                .append(",\n  \"scope\": {\"subnet\": ")
                .append(jsonString(redact ? "[hidden]" : result.subnet))
                .append(", \"addressesChecked\": ").append(result.scannedAddresses)
                .append(", \"durationMs\": ").append(result.durationMs)
                .append(", \"cancelled\": ").append(result.cancelled)
                .append(", \"upnpAnswered\": ").append(result.upnpAnswered)
                .append("},\n  \"hosts\": [");
        for (int i = 0; i < result.hosts.size(); i++) {
            Host host = result.hosts.get(i);
            if (i > 0) b.append(',');
            b.append("\n    {\"ip\": ").append(jsonString(redact ? "[hidden]" : host.ip))
                    .append(", \"gateway\": ").append(host.gateway)
                    .append(", \"self\": ").append(host.self)
                    .append(", \"mac\": ").append(jsonString(redact ? "[hidden]" : host.mac))
                    .append(", \"ports\": [");
            boolean first = true;
            for (int port : host.openPorts) {
                if (!first) b.append(", ");
                first = false;
                b.append("{\"port\": ").append(port)
                        .append(", \"service\": ").append(jsonString(serviceName(port)))
                        .append(", \"confirmed\": ")
                        .append(bannerConfirms(port, host.banners.get(port)))
                        .append(", \"banner\": ")
                        .append(jsonString(host.banners.containsKey(port)
                                ? host.banners.get(port) : ""))
                        .append('}');
            }
            b.append("], \"ssdpServer\": ").append(jsonString(host.ssdpServer)).append('}');
        }
        b.append("\n  ],\n  \"findings\": [");
        for (int i = 0; i < findings.size(); i++) {
            FindingEngine.Finding f = findings.get(i);
            if (i > 0) b.append(',');
            b.append("\n    {\"severity\": ").append(jsonString(f.severity.name()))
                    .append(", \"title\": ").append(jsonString(f.titleEn))
                    .append(", \"evidence\": ").append(jsonString(f.evidence))
                    .append(", \"confidence\": ").append(jsonString(f.confidenceEn))
                    .append(", \"impact\": ").append(jsonString(f.impactEn))
                    .append(", \"remediation\": ").append(jsonString(f.recommendationEn))
                    .append(", \"reference\": ").append(jsonString(f.cveReference))
                    .append('}');
        }
        b.append("\n  ]\n}\n");
        return b.toString();
    }

    /**
     * Parses a user target allowlist: comma/space separated IPv4 addresses.
     * Only private RFC1918 addresses are kept; anything else is dropped so
     * active testing can never leave the authorized local scope.
     */
    public static java.util.Set<String> parseAllowlist(String text) {
        java.util.Set<String> out = new java.util.LinkedHashSet<>();
        if (text == null) return out;
        for (String token : text.split("[,\\s;]+")) {
            String candidate = token.trim();
            if (candidate.isEmpty()) continue;
            long ip = parseIp(candidate);
            if (ip > 0 && isPrivate(ip)) out.add(ipToString(ip));
        }
        return out;
    }

    /** One audit-log line for an active test action. */
    public static String auditLine(String timestamp, String action, String scope) {
        return timestamp + " | " + action + " | scope=" + scope;
    }

    // ---------- Scanner (connect-only, bounded) ----------

    public static final class Scanner {
        private final AtomicBoolean cancelled = new AtomicBoolean(false);

        public void cancel() { cancelled.set(true); }

        public Result scan(String ownIp, String netmask, String gatewayIp, Progress progress) {
            return scan(ownIp, netmask, gatewayIp, SERVICE_PORTS, true, progress);
        }

        public Result scan(String ownIp, String netmask, String gatewayIp,
                           final int[] ports, final boolean collectBanners, Progress progress) {
            return scan(ownIp, netmask, gatewayIp, ports, collectBanners, null, progress);
        }

        public Result scan(String ownIp, String netmask, String gatewayIp,
                           final int[] ports, final boolean collectBanners,
                           java.util.Set<String> allowlist, Progress progress) {
            long start = System.currentTimeMillis();
            Result result = new Result();
            long ip = parseIp(ownIp);
            long mask = parseIp(netmask);
            List<String> subnetHosts = hostsInSubnet(ip, mask);
            if (allowlist != null && !allowlist.isEmpty()) {
                List<String> filtered = new ArrayList<>();
                for (String address : subnetHosts) {
                    if (allowlist.contains(address)) filtered.add(address);
                }
                subnetHosts = filtered;
                result.allowlistApplied = true;
            }
            final List<String> addresses = subnetHosts;
            result.scannedAddresses = addresses.size();
            result.subnet = addresses.isEmpty() ? ""
                    : ipToString(ip & mask) + "/" + prefixLength(mask);
            if (addresses.isEmpty()) {
                result.durationMs = System.currentTimeMillis() - start;
                return result;
            }

            Map<String, Host> found = Collections.synchronizedMap(new HashMap<String, Host>());
            ExecutorService pool = Executors.newFixedThreadPool(THREADS);
            try {
                // Phase 1: discovery — which addresses answer at all.
                AtomicInteger done = new AtomicInteger(0);
                for (final String address : addresses) {
                    pool.execute(new Runnable() {
                        @Override public void run() {
                            if (!cancelled.get()) {
                                for (int port : DISCOVERY_PORTS) {
                                    if (cancelled.get()) break;
                                    if (connects(address, port)) {
                                        Host host = hostFor(found, address, gatewayIp, ownIp);
                                        synchronized (host) { host.openPorts.add(port); }
                                        break;
                                    }
                                }
                            }
                            int d = done.incrementAndGet();
                            if (progress != null && d % 16 == 0) {
                                progress.onProgress("discovery", d, addresses.size());
                            }
                        }
                    });
                }
                pool.shutdown();
                pool.awaitTermination(3, TimeUnit.MINUTES);

                // Gateway and self always belong in the inventory.
                if (gatewayIp != null && !gatewayIp.isEmpty()) {
                    hostFor(found, gatewayIp, gatewayIp, ownIp);
                }
                hostFor(found, ownIp, gatewayIp, ownIp);

                // Phase 2: full service list on live hosts only.
                if (!cancelled.get()) {
                    ExecutorService pool2 = Executors.newFixedThreadPool(THREADS);
                    final List<Host> live = new ArrayList<>(found.values());
                    final AtomicInteger done2 = new AtomicInteger(0);
                    final int total2 = live.size() * ports.length;
                    for (final Host host : live) {
                        for (final int port : ports) {
                            pool2.execute(new Runnable() {
                                @Override public void run() {
                                    if (!cancelled.get() && connects(host.ip, port)) {
                                        synchronized (host) { host.openPorts.add(port); }
                                        if (collectBanners && isBannerPort(port)) {
                                            String banner = grabBanner(host.ip, port);
                                            if (!banner.isEmpty()) {
                                                synchronized (host) {
                                                    host.banners.put(port, banner);
                                                }
                                            }
                                        }
                                    }
                                    int d = done2.incrementAndGet();
                                    if (progress != null && d % 32 == 0) {
                                        progress.onProgress("services", d, total2);
                                    }
                                }
                            });
                        }
                    }
                    pool2.shutdown();
                    pool2.awaitTermination(3, TimeUnit.MINUTES);
                }

                // Phase 3: UPnP/SSDP discovery (standard M-SEARCH).
                if (!cancelled.get()) {
                    if (progress != null) progress.onProgress("upnp", 0, 1);
                    Map<String, String> ssdp = ssdpDiscovery();
                    result.upnpAnswered = !ssdp.isEmpty();
                    for (Map.Entry<String, String> e : ssdp.entrySet()) {
                        Host host = hostFor(found, e.getKey(), gatewayIp, ownIp);
                        host.ssdpServer = e.getValue().isEmpty() ? "UPnP device" : e.getValue();
                    }
                }

                // MAC addresses from the kernel ARP cache when readable.
                Map<String, String> arp = readArpCache();
                for (Host host : found.values()) {
                    String mac = arp.get(host.ip);
                    if (mac != null) host.mac = mac;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                cancelled.set(true);
            } finally {
                pool.shutdownNow();
            }

            result.hosts.addAll(found.values());
            Collections.sort(result.hosts, new Comparator<Host>() {
                @Override public int compare(Host a, Host b) {
                    if (a.gateway != b.gateway) return a.gateway ? -1 : 1;
                    if (a.self != b.self) return a.self ? -1 : 1;
                    return Long.compare(parseIp(a.ip), parseIp(b.ip));
                }
            });
            result.cancelled = cancelled.get();
            result.durationMs = System.currentTimeMillis() - start;
            return result;
        }

        private Host hostFor(Map<String, Host> found, String ip, String gatewayIp, String ownIp) {
            synchronized (found) {
                Host host = found.get(ip);
                if (host == null) {
                    host = new Host(ip);
                    host.gateway = ip.equals(gatewayIp);
                    host.self = ip.equals(ownIp);
                    found.put(ip, host);
                }
                return host;
            }
        }

        /** Connect-only check. No bytes are sent to the service. */
        private boolean connects(String ip, int port) {
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(ip, port), CONNECT_TIMEOUT_MS);
                return true;
            } catch (Exception e) {
                return false;
            } finally {
                try { socket.close(); } catch (Exception ignored) {}
            }
        }

        private boolean isBannerPort(int port) {
            for (int p : BANNER_PORTS) if (p == port) return true;
            return false;
        }

        /** Reads a greeting banner only; sends nothing, no authentication. */
        private String grabBanner(String ip, int port) {
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(ip, port), CONNECT_TIMEOUT_MS);
                socket.setSoTimeout(450);
                byte[] buffer = new byte[256];
                int read = socket.getInputStream().read(buffer);
                if (read <= 0) return "";
                return sanitizeBanner(new String(buffer, 0, read,
                        java.nio.charset.StandardCharsets.ISO_8859_1));
            } catch (Exception e) {
                return "";
            } finally {
                try { socket.close(); } catch (Exception ignored) {}
            }
        }

        private Map<String, String> ssdpDiscovery() {
            Map<String, String> out = new HashMap<>();
            DatagramSocket socket = null;
            try {
                socket = new DatagramSocket();
                socket.setSoTimeout(600);
                String request = "M-SEARCH * HTTP/1.1\r\n"
                        + "HOST: 239.255.255.250:1900\r\n"
                        + "MAN: \"ssdp:discover\"\r\n"
                        + "MX: 2\r\n"
                        + "ST: upnp:rootdevice\r\n\r\n";
                byte[] data = request.getBytes(StandardCharsets.UTF_8);
                DatagramPacket packet = new DatagramPacket(data, data.length,
                        InetAddress.getByName("239.255.255.250"), 1900);
                socket.send(packet);
                long deadline = System.currentTimeMillis() + 2600;
                byte[] buffer = new byte[2048];
                while (System.currentTimeMillis() < deadline && !cancelled.get()) {
                    DatagramPacket response = new DatagramPacket(buffer, buffer.length);
                    try {
                        socket.receive(response);
                    } catch (Exception timeout) {
                        continue;
                    }
                    String from = response.getAddress().getHostAddress();
                    if (parseIp(from) >= 0 && isPrivate(parseIp(from))) {
                        String text = new String(response.getData(), 0, response.getLength(),
                                StandardCharsets.UTF_8);
                        out.put(from, parseSsdpServer(text));
                    }
                }
            } catch (Exception ignored) {
                // SSDP is best-effort; absence proves nothing either way.
            } finally {
                if (socket != null) socket.close();
            }
            return out;
        }

        private Map<String, String> readArpCache() {
            StringBuilder content = new StringBuilder();
            BufferedReader reader = null;
            try {
                reader = new BufferedReader(new FileReader("/proc/net/arp"));
                String line;
                while ((line = reader.readLine()) != null) content.append(line).append("\n");
            } catch (Exception ignored) {
                // Modern Android usually blocks this; MACs stay unknown.
            } finally {
                if (reader != null) {
                    try { reader.close(); } catch (Exception ignored) {}
                }
            }
            return parseArp(content.toString());
        }
    }
}
