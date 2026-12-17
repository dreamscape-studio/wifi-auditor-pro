package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-logic network tools (parity stage 19, v4.7.0): subnet calculator,
 * offline IP scope/special-range info, named port-scan profiles, gateway
 * latency history, and a traceroute hop-line parser. No network access
 * here; active probing lives in {@link AdminTools} and stays private-only.
 *
 * <p>IP info is offline classification only (RFC 1918/6598/6890 style
 * special ranges). It is NOT a whois/ownership lookup and never claims
 * who owns an address.
 */
public final class NetworkTools {
    private NetworkTools() {}

    // ---------- Subnet calculator ----------

    public static final class Subnet {
        public final String ip;
        public final int prefix;
        public final String network;
        public final String broadcast;
        public final String firstHost;
        public final String lastHost;
        public final String netmask;
        public final String wildcard;
        /** Usable hosts: /31 = 2 (RFC 3021 point-to-point), /32 = 1. */
        public final long hostCount;
        public final long totalAddresses;

        Subnet(String ip, int prefix, long network, long broadcast,
               long firstHost, long lastHost, long netmask,
               long hostCount, long totalAddresses) {
            this.ip = ip;
            this.prefix = prefix;
            this.network = NetworkRecon.ipToString(network);
            this.broadcast = NetworkRecon.ipToString(broadcast);
            this.firstHost = NetworkRecon.ipToString(firstHost);
            this.lastHost = NetworkRecon.ipToString(lastHost);
            this.netmask = NetworkRecon.ipToString(netmask);
            this.wildcard = NetworkRecon.ipToString((~netmask) & 0xffffffffL);
            this.hostCount = hostCount;
            this.totalAddresses = totalAddresses;
        }
    }

    /** Parses "a.b.c.d/prefix" (prefix 0-32). Returns null when invalid. */
    public static Subnet subnet(String cidr) {
        if (cidr == null) return null;
        String text = cidr.trim();
        int slash = text.indexOf('/');
        if (slash <= 0 || slash != text.lastIndexOf('/')) return null;
        long ip = NetworkRecon.parseIp(text.substring(0, slash).trim());
        if (ip < 0) return null;
        String prefixText = text.substring(slash + 1).trim();
        if (prefixText.isEmpty() || prefixText.length() > 2) return null;
        int prefix;
        try {
            prefix = Integer.parseInt(prefixText);
        } catch (NumberFormatException e) {
            return null;
        }
        if (prefix < 0 || prefix > 32) return null;
        long netmask = prefix == 0 ? 0L
                : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
        long network = ip & netmask;
        long broadcast = network | ((~netmask) & 0xffffffffL);
        long total = 1L << (32 - prefix);
        long firstHost;
        long lastHost;
        long hostCount;
        if (prefix == 32) {
            firstHost = ip;
            lastHost = ip;
            hostCount = 1;
        } else if (prefix == 31) {
            // RFC 3021: both addresses usable, no network/broadcast waste.
            firstHost = network;
            lastHost = broadcast;
            hostCount = 2;
        } else {
            firstHost = network + 1;
            lastHost = broadcast - 1;
            hostCount = total - 2;
        }
        return new Subnet(NetworkRecon.ipToString(ip), prefix, network,
                broadcast, firstHost, lastHost, netmask, hostCount, total);
    }

    // ---------- Offline IP info ----------

    public static final class IpInfo {
        public final String ip;
        /** private, loopback, link-local, cgnat, multicast, reserved, public */
        public final String scope;
        /** Special-range name, e.g. "RFC 1918 private (192.168.0.0/16)". */
        public final String rangeName;

        IpInfo(String ip, String scope, String rangeName) {
            this.ip = ip;
            this.scope = scope;
            this.rangeName = rangeName;
        }
    }

    private static boolean in(long ip, String baseIp, int prefix) {
        long base = NetworkRecon.parseIp(baseIp);
        long mask = prefix == 0 ? 0L : (0xffffffffL << (32 - prefix)) & 0xffffffffL;
        return base >= 0 && (ip & mask) == (base & mask);
    }

    /** Offline scope classification. Null when the address is invalid. */
    public static IpInfo ipInfo(String ipText) {
        if (ipText == null) return null;
        long ip = NetworkRecon.parseIp(ipText.trim());
        if (ip < 0) return null;
        String ipStr = NetworkRecon.ipToString(ip);
        long a = (ip >> 24) & 0xff;
        if (ip == 0) return new IpInfo(ipStr, "reserved", "Unspecified address (0.0.0.0)");
        if (ip == 0xffffffffL) return new IpInfo(ipStr, "reserved", "Limited broadcast (255.255.255.255)");
        if (a == 127) return new IpInfo(ipStr, "loopback", "Loopback (127.0.0.0/8)");
        if (a == 10) return new IpInfo(ipStr, "private", "RFC 1918 private (10.0.0.0/8)");
        if (in(ip, "172.16.0.0", 12)) return new IpInfo(ipStr, "private", "RFC 1918 private (172.16.0.0/12)");
        if (in(ip, "192.168.0.0", 16)) return new IpInfo(ipStr, "private", "RFC 1918 private (192.168.0.0/16)");
        if (in(ip, "169.254.0.0", 16)) return new IpInfo(ipStr, "link-local", "Link-local (169.254.0.0/16)");
        if (in(ip, "100.64.0.0", 10)) return new IpInfo(ipStr, "cgnat", "CGNAT shared address space (100.64.0.0/10)");
        if (in(ip, "192.0.2.0", 24))
            return new IpInfo(ipStr, "reserved", "TEST-NET-1 documentation (192.0.2.0/24)");
        if (in(ip, "198.51.100.0", 24))
            return new IpInfo(ipStr, "reserved", "TEST-NET-2 documentation (198.51.100.0/24)");
        if (in(ip, "203.0.113.0", 24))
            return new IpInfo(ipStr, "reserved", "TEST-NET-3 documentation (203.0.113.0/24)");
        if (in(ip, "198.18.0.0", 15)) return new IpInfo(ipStr, "reserved", "Benchmarking (198.18.0.0/15)");
        if (in(ip, "192.88.99.0", 24))
            return new IpInfo(ipStr, "reserved", "Deprecated 6to4 relay anycast (192.88.99.0/24)");
        if (in(ip, "192.0.0.0", 24)) return new IpInfo(ipStr, "reserved", "IETF protocol assignments (192.0.0.0/24)");
        if (a == 0) return new IpInfo(ipStr, "reserved", "\"This host on this network\" (0.0.0.0/8)");
        if (a >= 224 && a <= 239) return new IpInfo(ipStr, "multicast", "Multicast (224.0.0.0/4)");
        if (a >= 240) return new IpInfo(ipStr, "reserved", "Reserved for future use (240.0.0.0/4)");
        return new IpInfo(ipStr, "public",
                "Global unicast — no special range (offline check only, not a whois lookup)");
    }

    // ---------- Port-scan profiles ----------

    private static final int[] QUICK_PORTS = {22, 53, 80, 443, 445, 3389, 8080};
    private static final int[] COMMON_PORTS = {
            21, 22, 23, 25, 53, 80, 110, 139, 143, 161, 389, 443, 445, 554,
            631, 993, 995, 1723, 3306, 3389, 5000, 5060, 5900, 8000, 8080,
            8443, 9100};
    private static final int[] EXTENDED_PORTS = {
            21, 22, 23, 25, 53, 69, 80, 110, 111, 135, 139, 143, 161, 179,
            389, 427, 443, 445, 465, 514, 548, 554, 587, 631, 873, 993, 995,
            1080, 1194, 1433, 1521, 1723, 1883, 2049, 2375, 3000, 3128, 3306,
            3389, 3478, 4000, 4444, 4500, 5000, 5001, 5060, 5222, 5353, 5432,
            5555, 5672, 5900, 6379, 7001, 7070, 7443, 8000, 8008, 8009, 8080,
            8081, 8086, 8096, 8123, 8200, 8291, 8443, 8883, 8888, 9000, 9090,
            9100, 9200, 9300, 10000, 11211, 27017, 32400};

    /** Named profile ("quick"/"common"/"extended"), deduped and sorted. */
    public static List<Integer> portProfile(String name) {
        int[] source;
        if ("quick".equals(name)) source = QUICK_PORTS;
        else if ("common".equals(name)) source = COMMON_PORTS;
        else if ("extended".equals(name)) source = EXTENDED_PORTS;
        else return new ArrayList<>();
        return new ArrayList<>(new TreeSet<>(toList(source)));
    }

    private static List<Integer> toList(int[] ports) {
        List<Integer> out = new ArrayList<>();
        for (int port : ports) out.add(port);
        return out;
    }

    /** Profile as "22,53,80" text for the ports input field. */
    public static String portProfileCsv(String name) {
        StringBuilder sb = new StringBuilder();
        for (int port : portProfile(name)) {
            if (sb.length() > 0) sb.append(',');
            sb.append(port);
        }
        return sb.toString();
    }

    // ---------- Latency history ----------

    public static final class LatencySample {
        public final long timestampMs;
        public final double ms;

        public LatencySample(long timestampMs, double ms) {
            this.timestampMs = timestampMs;
            this.ms = ms;
        }
    }

    public static final class LatencyStats {
        public final int count;
        public final double avgMs;
        public final double minMs;
        public final double maxMs;
        /** Mean absolute change between consecutive samples. */
        public final double jitterMs;

        LatencyStats(int count, double avgMs, double minMs, double maxMs, double jitterMs) {
            this.count = count;
            this.avgMs = avgMs;
            this.minMs = minMs;
            this.maxMs = maxMs;
            this.jitterMs = jitterMs;
        }
    }

    /** One "timestampMs:ms" line per sample. */
    public static String encodeLatency(List<LatencySample> samples) {
        StringBuilder sb = new StringBuilder();
        if (samples != null) {
            for (LatencySample sample : samples) {
                if (sample == null) continue;
                if (sb.length() > 0) sb.append('\n');
                sb.append(sample.timestampMs).append(':')
                        .append(String.format(Locale.US, "%.2f", sample.ms));
            }
        }
        return sb.toString();
    }

    /** Malformed lines are skipped, never fatal. */
    public static List<LatencySample> decodeLatency(String encoded) {
        List<LatencySample> out = new ArrayList<>();
        if (encoded == null || encoded.trim().isEmpty()) return out;
        for (String line : encoded.split("\n")) {
            String[] parts = line.trim().split(":");
            if (parts.length != 2) continue;
            try {
                long timestamp = Long.parseLong(parts[0].trim());
                double ms = Double.parseDouble(parts[1].trim());
                if (timestamp < 0 || ms < 0 || Double.isNaN(ms)) continue;
                out.add(new LatencySample(timestamp, ms));
            } catch (NumberFormatException ignored) {
                // skip corrupt line, keep the rest of the history
            }
        }
        return out;
    }

    /** Appends one sample, keeping only the newest {@code cap} entries. */
    public static String appendLatency(String encoded, long timestampMs,
                                       double ms, int cap) {
        List<LatencySample> samples = decodeLatency(encoded);
        if (ms >= 0 && timestampMs >= 0) samples.add(new LatencySample(timestampMs, ms));
        int safeCap = cap <= 0 ? 50 : cap;
        while (samples.size() > safeCap) samples.remove(0);
        return encodeLatency(samples);
    }

    public static LatencyStats latencyStats(List<LatencySample> samples) {
        if (samples == null || samples.isEmpty()) {
            return new LatencyStats(0, -1, -1, -1, 0);
        }
        double sum = 0;
        double min = Double.MAX_VALUE;
        double max = -Double.MAX_VALUE;
        double jitterSum = 0;
        for (int i = 0; i < samples.size(); i++) {
            double ms = samples.get(i).ms;
            sum += ms;
            min = Math.min(min, ms);
            max = Math.max(max, ms);
            if (i > 0) jitterSum += Math.abs(ms - samples.get(i - 1).ms);
        }
        double jitter = samples.size() < 2 ? 0 : jitterSum / (samples.size() - 1);
        return new LatencyStats(samples.size(), sum / samples.size(), min, max, jitter);
    }

    // ---------- Traceroute hop parsing ----------

    public static final class Hop {
        public final String ip;
        /** Null when the hop answered with an ICMP error (no timing). */
        public final Double ms;
        public final boolean ttlExceeded;
        /** True for an echo reply from the hop itself. */
        public final boolean reply;

        public Hop(String ip, Double ms, boolean ttlExceeded, boolean reply) {
            this.ip = ip;
            this.ms = ms;
            this.ttlExceeded = ttlExceeded;
            this.reply = reply;
        }
    }

    private static final Pattern HOP_IP = Pattern.compile(
            "(?:bytes from|from)\\s+([0-9]{1,3}(?:\\.[0-9]{1,3}){3})",
            Pattern.CASE_INSENSITIVE);

    /**
     * Extracts the hop from one ping output line: an echo reply
     * ("64 bytes from 192.168.1.1: ... time=1.2 ms") or an ICMP error
     * ("From 10.0.0.1 icmp_seq=1 Time to live exceeded"). Null for
     * headers, statistics, empty or unrelated lines.
     */
    public static Hop parseHopLine(String line) {
        if (line == null) return null;
        String lower = line.toLowerCase(Locale.US);
        boolean ttlExceeded = lower.contains("time to live exceeded")
                || lower.contains("ttl exceeded");
        boolean unreachable = lower.contains("unreachable");
        boolean reply = lower.contains("bytes from");
        if (!ttlExceeded && !unreachable && !reply) return null;
        Matcher matcher = HOP_IP.matcher(line);
        if (!matcher.find()) return null;
        String ip = matcher.group(1);
        if (NetworkRecon.parseIp(ip) < 0) return null;
        return new Hop(ip, AdminTools.parsePingTimeMs(line), ttlExceeded, reply);
    }
}
