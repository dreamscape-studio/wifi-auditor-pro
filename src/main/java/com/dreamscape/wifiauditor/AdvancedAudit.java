package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Defensive duplicate-SSID analysis, exports, snapshot diffs and Wi-Fi QR payloads. */
public final class AdvancedAudit {
    private AdvancedAudit() {}

    public static final class NetworkInfo {
        public final String ssid;
        public final String bssid;
        public final String vendor;
        public final String security;
        public final int score;
        public final String band;
        public final int channel;
        public final int frequency;
        public final int signal;

        public NetworkInfo(String ssid, String bssid, String vendor, String security,
                           int score, String band, int channel, int frequency, int signal) {
            this.ssid = ssid == null ? "" : ssid;
            this.bssid = bssid == null ? "" : bssid;
            this.vendor = vendor == null ? "" : vendor;
            this.security = security == null ? "" : security;
            this.score = score;
            this.band = band == null ? "" : band;
            this.channel = channel;
            this.frequency = frequency;
            this.signal = signal;
        }
    }

    public static final class DuplicateGroup {
        public final String ssid;
        public final int accessPoints;
        public final boolean mixedSecurity;
        public final boolean hasOpenClone;
        public final boolean suspicious;

        DuplicateGroup(String ssid, int accessPoints, boolean mixedSecurity,
                       boolean hasOpenClone, boolean suspicious) {
            this.ssid = ssid;
            this.accessPoints = accessPoints;
            this.mixedSecurity = mixedSecurity;
            this.hasOpenClone = hasOpenClone;
            this.suspicious = suspicious;
        }
    }

    public static List<DuplicateGroup> duplicateGroups(List<NetworkInfo> networks) {
        Map<String, List<NetworkInfo>> bySsid = new HashMap<>();
        for (NetworkInfo n : networks) {
            if (n.ssid.trim().isEmpty()) continue;
            String key = n.ssid; // SSIDs are case-sensitive
            List<NetworkInfo> list = bySsid.get(key);
            if (list == null) {
                list = new ArrayList<>();
                bySsid.put(key, list);
            }
            list.add(n);
        }
        List<DuplicateGroup> out = new ArrayList<>();
        for (List<NetworkInfo> list : bySsid.values()) {
            if (list.size() < 2) continue;
            Set<String> securities = new HashSet<>();
            boolean open = false;
            boolean protectedNetwork = false;
            int minScore = 100;
            int maxScore = 0;
            for (NetworkInfo n : list) {
                securities.add(n.security);
                if ("Open".equals(n.security)) open = true;
                else protectedNetwork = true;
                minScore = Math.min(minScore, n.score);
                maxScore = Math.max(maxScore, n.score);
            }
            boolean mixed = securities.size() > 1;
            boolean openClone = open && protectedNetwork;
            boolean suspicious = openClone || (mixed && maxScore - minScore >= 35);
            out.add(new DuplicateGroup(list.get(0).ssid, list.size(), mixed, openClone, suspicious));
        }
        return out;
    }

    public static int suspiciousCount(List<NetworkInfo> networks) {
        int count = 0;
        for (DuplicateGroup g : duplicateGroups(networks)) if (g.suspicious) count++;
        return count;
    }

    public static String csvCell(String value) {
        String raw = value == null ? "" : value;
        StringBuilder clean = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            // Strip NUL/control characters that can confuse spreadsheet parsers.
            if (c == '\n' || c == '\r' || c == '\t') clean.append(' ');
            else if (c >= 0x20 && c != 0x7f) clean.append(c);
        }
        String v = clean.toString();
        String trimmed = v.trim();
        if (!trimmed.isEmpty() && "=+-@|%".indexOf(trimmed.charAt(0)) >= 0) {
            v = "'" + v;
        }
        return "\"" + v.replace("\"", "\"\"") + "\"";
    }

    public static String toCsv(List<NetworkInfo> networks) {
        StringBuilder b = new StringBuilder();
        b.append("ssid,bssid,vendor,security,score,band,channel,frequency_mhz,signal_dbm\n");
        for (NetworkInfo n : networks) {
            b.append(csvCell(n.ssid)).append(',')
                    .append(csvCell(n.bssid)).append(',')
                    .append(csvCell(n.vendor)).append(',')
                    .append(csvCell(n.security)).append(',')
                    .append(n.score).append(',')
                    .append(csvCell(n.band)).append(',')
                    .append(n.channel).append(',')
                    .append(n.frequency).append(',')
                    .append(n.signal).append('\n');
        }
        return b.toString();
    }

    private static String jsonString(String value) {
        String v = value == null ? "" : value;
        StringBuilder b = new StringBuilder("\"");
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default:
                    if (c < 0x20 || c == 0x7f || c == '\u2028' || c == '\u2029') {
                        b.append(String.format(Locale.US, "\\u%04x", (int) c));
                    }
                    else b.append(c);
            }
        }
        return b.append('"').toString();
    }

    public static String toJson(List<NetworkInfo> networks, String generatedAt) {
        StringBuilder b = new StringBuilder();
        b.append("{\n  \"app\": \"WiFi Auditor Pro\",\n  \"generatedAt\": ")
                .append(jsonString(generatedAt)).append(",\n  \"networks\": [");
        for (int i = 0; i < networks.size(); i++) {
            NetworkInfo n = networks.get(i);
            if (i > 0) b.append(',');
            b.append("\n    {")
                    .append("\"ssid\": ").append(jsonString(n.ssid)).append(", ")
                    .append("\"bssid\": ").append(jsonString(n.bssid)).append(", ")
                    .append("\"vendor\": ").append(jsonString(n.vendor)).append(", ")
                    .append("\"security\": ").append(jsonString(n.security)).append(", ")
                    .append("\"score\": ").append(n.score).append(", ")
                    .append("\"band\": ").append(jsonString(n.band)).append(", ")
                    .append("\"channel\": ").append(n.channel).append(", ")
                    .append("\"frequencyMhz\": ").append(n.frequency).append(", ")
                    .append("\"signalDbm\": ").append(n.signal)
                    .append('}');
        }
        if (!networks.isEmpty()) b.append("\n  ");
        b.append("]\n}\n");
        return b.toString();
    }

    public static Set<String> parseBssids(String stored) {
        Set<String> out = new HashSet<>();
        if (stored == null || stored.isEmpty()) return out;
        for (String part : stored.split(",")) {
            String v = part.trim().toUpperCase(Locale.US);
            if (!v.isEmpty()) out.add(v);
        }
        return out;
    }

    public static String joinBssids(List<NetworkInfo> networks) {
        StringBuilder b = new StringBuilder();
        for (NetworkInfo n : networks) {
            if (b.length() > 0) b.append(',');
            b.append(n.bssid.toUpperCase(Locale.US));
        }
        return b.toString();
    }

    public static int[] snapshotDiff(Set<String> previous, List<NetworkInfo> current) {
        Set<String> now = new HashSet<>();
        for (NetworkInfo n : current) now.add(n.bssid.toUpperCase(Locale.US));
        int added = 0;
        int removed = 0;
        for (String bssid : now) if (!previous.contains(bssid)) added++;
        for (String bssid : previous) if (!now.contains(bssid)) removed++;
        return new int[]{added, removed};
    }

    private static String escapeWifi(String value) {
        String v = value == null ? "" : value;
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < v.length(); i++) {
            char c = v.charAt(i);
            if (c == '\\' || c == ';' || c == ',' || c == '"' || c == ':') b.append('\\');
            b.append(c);
        }
        return b.toString();
    }

    /** Standard WIFI: payload for sharing a network the user owns. */
    public static String wifiQrPayload(String ssid, String password, String security, boolean hidden) {
        String type = security == null ? "WPA" : security.toUpperCase(Locale.US);
        if (!type.equals("WPA") && !type.equals("WPA3") && !type.equals("WEP") && !type.equals("NOPASS")) {
            type = "WPA";
        }
        StringBuilder b = new StringBuilder("WIFI:T:").append(type)
                .append(";S:").append(escapeWifi(ssid)).append(';');
        if (!"NOPASS".equals(type)) b.append("P:").append(escapeWifi(password)).append(';');
        if (hidden) b.append("H:true;");
        return b.append(';').toString();
    }
}
