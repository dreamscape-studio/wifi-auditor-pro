package com.dreamscape.wifiauditor;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Professional network administration tools (competitor-grade, defensive):
 * Wake-on-LAN for your own devices, ping, single-host custom port check,
 * DNS lookup, and gateway latency/jitter measurement. Active targets are
 * restricted to private RFC1918 addresses.
 */
public final class AdminTools {
    private AdminTools() {}

    // ---------- Wake-on-LAN ----------

    public static byte[] parseMac(String mac) {
        if (mac == null) return null;
        String cleaned = mac.trim().replace("-", ":").replace(".", ":");
        String[] parts = cleaned.split(":");
        if (parts.length == 1 && cleaned.length() == 12) {
            parts = new String[6];
            for (int i = 0; i < 6; i++) parts[i] = cleaned.substring(i * 2, i * 2 + 2);
        }
        if (parts.length != 6) return null;
        byte[] out = new byte[6];
        for (int i = 0; i < 6; i++) {
            try {
                int value = Integer.parseInt(parts[i], 16);
                if (value < 0 || value > 255 || parts[i].length() > 2) return null;
                out[i] = (byte) value;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return out;
    }

    /** Standard magic packet: 6x 0xFF then the MAC repeated 16 times. */
    public static byte[] magicPacket(byte[] mac) {
        if (mac == null || mac.length != 6) return null;
        byte[] packet = new byte[102];
        for (int i = 0; i < 6; i++) packet[i] = (byte) 0xFF;
        for (int repeat = 0; repeat < 16; repeat++) {
            System.arraycopy(mac, 0, packet, 6 + repeat * 6, 6);
        }
        return packet;
    }

    public static boolean sendWakeOnLan(String macText, String broadcastIp) {
        byte[] packet = magicPacket(parseMac(macText));
        if (packet == null) return false;
        try {
            InetAddress target = InetAddress.getByName(
                    broadcastIp == null || broadcastIp.isEmpty() ? "255.255.255.255" : broadcastIp);
            DatagramSocket socket = new DatagramSocket();
            try {
                socket.setBroadcast(true);
                socket.send(new DatagramPacket(packet, packet.length, target, 9));
                socket.send(new DatagramPacket(packet, packet.length, target, 7));
                return true;
            } finally {
                socket.close();
            }
        } catch (Exception e) {
            return false;
        }
    }

    // ---------- Target validation ----------

    public static boolean isPrivateTarget(String ip) {
        long parsed = NetworkRecon.parseIp(ip == null ? "" : ip.trim());
        return parsed > 0 && NetworkRecon.isPrivate(parsed);
    }

    public static List<Integer> parsePortList(String text) {
        List<Integer> out = new ArrayList<>();
        if (text == null) return out;
        for (String token : text.split("[,\\s;]+")) {
            String part = token.trim();
            if (part.isEmpty()) continue;
            try {
                if (part.contains("-")) {
                    String[] range = part.split("-");
                    int from = Integer.parseInt(range[0]);
                    int to = Integer.parseInt(range[1]);
                    if (from < 1 || to > 65535 || to - from > 512) continue;
                    for (int port = from; port <= to; port++) {
                        if (!out.contains(port)) out.add(port);
                    }
                } else {
                    int port = Integer.parseInt(part);
                    if (port >= 1 && port <= 65535 && !out.contains(port)) out.add(port);
                }
            } catch (Exception ignored) {}
            if (out.size() >= 1024) break;
        }
        return out;
    }

    // ---------- Ping ----------

    private static final Pattern PING_TIME = Pattern.compile("time[=<]([0-9.]+)\\s*ms");

    public static Double parsePingTimeMs(String line) {
        if (line == null) return null;
        Matcher matcher = PING_TIME.matcher(line);
        if (!matcher.find()) return null;
        try {
            return Double.parseDouble(matcher.group(1));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public static final class PingResult {
        public final List<Double> timesMs = new ArrayList<>();
        public int sent;
        public String error = "";
        public double averageMs() {
            if (timesMs.isEmpty()) return -1;
            double sum = 0;
            for (double t : timesMs) sum += t;
            return sum / timesMs.size();
        }
        public double jitterMs() {
            if (timesMs.size() < 2) return 0;
            double sum = 0;
            for (int i = 1; i < timesMs.size(); i++) {
                sum += Math.abs(timesMs.get(i) - timesMs.get(i - 1));
            }
            return sum / (timesMs.size() - 1);
        }
        public int lossPercent() {
            if (sent == 0) return 100;
            return (int) Math.round(100.0 * (sent - timesMs.size()) / sent);
        }
    }

    /** ICMP ping via the system binary; private targets only. */
    public static PingResult ping(String ip, int count) {
        PingResult result = new PingResult();
        if (!isPrivateTarget(ip)) {
            result.error = "private-target-only";
            return result;
        }
        int safeCount = Math.max(1, Math.min(count, 10));
        result.sent = safeCount;
        try {
            Process process = new ProcessBuilder(
                    "/system/bin/ping", "-c", String.valueOf(safeCount),
                    "-W", "1", ip.trim()).redirectErrorStream(true).start();
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getInputStream()));
            String line;
            while ((line = reader.readLine()) != null) {
                Double time = parsePingTimeMs(line);
                if (time != null && line.contains("bytes from")) result.timesMs.add(time);
            }
            process.waitFor();
        } catch (Exception e) {
            result.error = e.getClass().getSimpleName();
        }
        return result;
    }

    // ---------- Single-host custom port check ----------

    public static List<Integer> checkPorts(String ip, List<Integer> ports) {
        List<Integer> open = new ArrayList<>();
        if (!isPrivateTarget(ip) || ports == null) return open;
        for (int port : ports) {
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(ip.trim(), port), 400);
                open.add(port);
            } catch (Exception ignored) {
            } finally {
                try { socket.close(); } catch (Exception ignored) {}
            }
        }
        return open;
    }

    // ---------- DNS lookup ----------

    public static boolean isValidHostname(String host) {
        if (host == null) return false;
        String h = host.trim().toLowerCase(Locale.US);
        return h.length() >= 3 && h.length() <= 253
                && h.matches("[a-z0-9.-]+") && h.contains(".")
                && !h.startsWith(".") && !h.endsWith(".") && !h.contains("..");
    }

    public static List<String> dnsLookup(String host) {
        List<String> out = new ArrayList<>();
        if (!isValidHostname(host)) return out;
        try {
            for (InetAddress address : InetAddress.getAllByName(host.trim())) {
                String ip = address.getHostAddress();
                if (ip != null && !out.contains(ip)) out.add(ip);
            }
        } catch (Exception ignored) {}
        return out;
    }

    // ---------- Gateway latency (TCP connect timing) ----------

    public static PingResult gatewayLatency(String gatewayIp, int samples) {
        PingResult result = new PingResult();
        if (!isPrivateTarget(gatewayIp)) {
            result.error = "private-target-only";
            return result;
        }
        int safeSamples = Math.max(1, Math.min(samples, 10));
        result.sent = safeSamples;
        for (int i = 0; i < safeSamples; i++) {
            long start = System.nanoTime();
            Socket socket = new Socket();
            try {
                socket.connect(new InetSocketAddress(gatewayIp.trim(), 53), 800);
                result.timesMs.add((System.nanoTime() - start) / 1_000_000.0);
            } catch (Exception e) {
                // A refused connection still proves round-trip reachability.
                if (e.getMessage() != null
                        && e.getMessage().toLowerCase(Locale.US).contains("refused")) {
                    result.timesMs.add((System.nanoTime() - start) / 1_000_000.0);
                }
            } finally {
                try { socket.close(); } catch (Exception ignored) {}
            }
        }
        return result;
    }

    // ---------- Traceroute (ICMP TTL stepping) ----------

    public static final class TraceResult {
        /** One entry per TTL; a silent hop has ip "" (shown as *). */
        public final List<NetworkTools.Hop> hops = new ArrayList<>();
        public boolean reached;
        public String error = "";
    }

    /**
     * Traceroute by sending one ping per TTL value (ping -c1 -W1 -t ttl)
     * and parsing the ICMP time-exceeded / echo-reply lines. Private
     * targets only, like every active tool here.
     */
    public static TraceResult traceroute(String ip, int maxHops) {
        TraceResult result = new TraceResult();
        if (!isPrivateTarget(ip)) {
            result.error = "private-target-only";
            return result;
        }
        int safeMax = Math.max(1, Math.min(maxHops, 30));
        String target = ip.trim();
        for (int ttl = 1; ttl <= safeMax; ttl++) {
            NetworkTools.Hop hop = null;
            try {
                Process process = new ProcessBuilder(
                        "/system/bin/ping", "-c", "1", "-W", "1",
                        "-t", String.valueOf(ttl), target)
                        .redirectErrorStream(true).start();
                BufferedReader reader = new BufferedReader(
                        new InputStreamReader(process.getInputStream()));
                String line;
                while ((line = reader.readLine()) != null) {
                    NetworkTools.Hop parsed = NetworkTools.parseHopLine(line);
                    if (parsed != null) {
                        hop = parsed;
                        break;
                    }
                }
                process.waitFor();
            } catch (Exception e) {
                result.error = e.getClass().getSimpleName();
                break;
            }
            if (hop == null) {
                result.hops.add(new NetworkTools.Hop("", null, false, false));
                continue;
            }
            result.hops.add(hop);
            if (hop.reply && target.equals(hop.ip)) {
                result.reached = true;
                break;
            }
        }
        return result;
    }
}
