package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Monitoring & alerts (v4.9.0, parity stage 17): pure, testable logic for
 * optional background checks of the user's own environment.
 *
 * The monitor only ever compares observations the app already makes
 * (Wi-Fi scan results, the wireless baseline, known-device registry and
 * the posture score) and raises plain-language alerts. It never connects
 * to, probes or interferes with any network or device. Android limits
 * background Wi-Fi scans, so a scheduled check reads the most recent
 * scan results Android holds; that limitation is stated in the UI.
 */
public final class Monitoring {
    private Monitoring() {}

    public static final String NEW_DEVICE = "new_device";
    public static final String ROGUE_AP = "rogue_ap";
    public static final String SECURITY_DOWNGRADE = "security_downgrade";
    public static final String POSTURE_DROP = "posture_drop";
    public static final String NEW_OPEN_NETWORK = "new_open_network";

    /** Severity: 1 info, 2 warning, 3 high. */
    public static final class Alert {
        public final String type;
        public final String key;      // stable dedupe key
        public final int severity;
        public final String detail;   // SSID / MAC / score detail, may be ""

        public Alert(String type, String key, int severity, String detail) {
            this.type = type == null ? "" : type;
            this.key = key == null ? this.type : key;
            this.severity = Math.max(1, Math.min(3, severity));
            this.detail = detail == null ? "" : detail;
        }
    }

    /** Interval choices offered in the UI, in minutes. */
    public static final int[] INTERVALS_MINUTES = {30, 60, 180, 360, 720};

    public static int normalizeInterval(int minutes) {
        int best = INTERVALS_MINUTES[1];
        int bestDiff = Integer.MAX_VALUE;
        for (int option : INTERVALS_MINUTES) {
            int diff = Math.abs(option - minutes);
            // Ties go to the longer, battery-friendlier interval.
            if (diff <= bestDiff) { bestDiff = diff; best = option; }
        }
        return best;
    }

    public static String intervalLabel(int minutes, boolean arabic) {
        int m = normalizeInterval(minutes);
        if (m < 60) return arabic ? "كل " + m + " دقيقة" : "Every " + m + " minutes";
        int hours = m / 60;
        if (arabic) return hours == 1 ? "كل ساعة" : "كل " + hours + " ساعات";
        return hours == 1 ? "Every hour" : "Every " + hours + " hours";
    }

    /** Next scheduled check time; never in the past. */
    public static long nextRunMs(long nowMs, int intervalMinutes) {
        return nowMs + normalizeInterval(intervalMinutes) * 60_000L;
    }

    /**
     * Quiet hours (default 23:00-07:00 local): alerts are still recorded
     * in history but no notification is posted. Handles ranges that wrap
     * midnight. startHour == endHour disables quiet hours.
     */
    public static boolean inQuietHours(int hourOfDay, int startHour, int endHour) {
        int h = ((hourOfDay % 24) + 24) % 24;
        int s = ((startHour % 24) + 24) % 24;
        int e = ((endHour % 24) + 24) % 24;
        if (s == e) return false;
        if (s < e) return h >= s && h < e;
        return h >= s || h < e;
    }

    /**
     * Evaluate one monitoring check from real observations only.
     *
     * @param knownDeviceMacs  MACs already in the user's device registry
     * @param observedDeviceMacs MACs observed now (may be empty when no
     *                           authorized discovery has run; then no
     *                           new-device alert can fire)
     * @param wirelessBaseline encoded baseline (WirelessIntel format), may be ""
     * @param knownSsids       SSIDs known when monitoring was enabled;
     *                         empty means the new-open-network check is off
     * @param currentBss       latest scan results
     * @param previousScore    posture score at last check, -1 if unknown
     * @param currentScore     posture score now, -1 if unknown
     */
    public static List<Alert> evaluate(Set<String> knownDeviceMacs,
                                       Set<String> observedDeviceMacs,
                                       String wirelessBaseline,
                                       Set<String> knownSsids,
                                       List<WirelessIntel.Bss> currentBss,
                                       int previousScore, int currentScore) {
        List<Alert> out = new ArrayList<>();
        Set<String> known = normalizeMacs(knownDeviceMacs);
        for (String mac : normalizeMacs(observedDeviceMacs)) {
            if (!known.contains(mac)) {
                out.add(new Alert(NEW_DEVICE, NEW_DEVICE + ":" + mac, 2, mac));
            }
        }
        List<WirelessIntel.Bss> bss = currentBss == null
                ? new ArrayList<WirelessIntel.Bss>() : currentBss;
        for (WirelessIntel.RogueSignal r : WirelessIntel.rogueSignals(bss)) {
            if (r.suspicious()) {
                out.add(new Alert(ROGUE_AP, ROGUE_AP + ":" + r.ssid, 3, r.ssid));
            }
        }
        if (wirelessBaseline != null && !wirelessBaseline.isEmpty()) {
            for (WirelessIntel.Change ch
                    : WirelessIntel.configChanges(wirelessBaseline, bss)) {
                if (ch.downgrade) {
                    out.add(new Alert(SECURITY_DOWNGRADE,
                            SECURITY_DOWNGRADE + ":" + ch.bssid, 3,
                            ch.bssid + " " + ch.detail));
                }
            }
        }
        Set<String> baselineSsids = knownSsids == null
                ? new LinkedHashSet<String>() : knownSsids;
        if (!baselineSsids.isEmpty()) {
            for (WirelessIntel.Bss b : bss) {
                if (b.ssid != null && !b.ssid.isEmpty()
                        && !baselineSsids.contains(b.ssid)
                        && b.audit().open) {
                    out.add(new Alert(NEW_OPEN_NETWORK,
                            NEW_OPEN_NETWORK + ":" + b.ssid, 2, b.ssid));
                }
            }
        }
        if (previousScore >= 0 && currentScore >= 0
                && previousScore - currentScore >= 15) {
            out.add(new Alert(POSTURE_DROP, POSTURE_DROP, 2,
                    previousScore + " -> " + currentScore));
        }
        return dedupe(out);
    }

    static Set<String> normalizeMacs(Set<String> macs) {
        Set<String> out = new LinkedHashSet<>();
        if (macs == null) return out;
        for (String mac : macs) {
            if (mac == null) continue;
            String m = mac.trim().toUpperCase(Locale.US);
            if (!m.isEmpty()) out.add(m);
        }
        return out;
    }

    /** Keep the highest-severity alert per dedupe key, stable order. */
    public static List<Alert> dedupe(List<Alert> alerts) {
        Map<String, Alert> byKey = new LinkedHashMap<>();
        if (alerts != null) {
            for (Alert a : alerts) {
                if (a == null) continue;
                Alert existing = byKey.get(a.key);
                if (existing == null || a.severity > existing.severity) {
                    byKey.put(a.key, a);
                }
            }
        }
        return new ArrayList<>(byKey.values());
    }

    /**
     * Cooldown filter: an alert key notified within cooldownMs is
     * suppressed unless its severity rose above the last notified one.
     * lastNotified maps key -> "timestampMs:severity".
     */
    public static List<Alert> applyCooldown(List<Alert> alerts,
                                            Map<String, String> lastNotified,
                                            long nowMs, long cooldownMs) {
        List<Alert> out = new ArrayList<>();
        if (alerts == null) return out;
        for (Alert a : alerts) {
            String record = lastNotified == null ? null : lastNotified.get(a.key);
            if (record != null) {
                long when = parseLong(record.split(":", -1)[0]);
                int severity = (int) parseLong(
                        record.contains(":") ? record.split(":", -1)[1] : "0");
                if (nowMs - when < cooldownMs && a.severity <= severity) continue;
            }
            out.add(a);
        }
        return out;
    }

    public static String cooldownRecord(long nowMs, int severity) {
        return nowMs + ":" + severity;
    }

    // ---- Alert history (one line per alert, capped) -------------------
    // timestampMs|type|severity|detail   (detail escaped)

    public static final int HISTORY_CAP = 100;

    public static String appendHistory(String existing, long timestampMs,
                                       Alert alert, int cap) {
        if (alert == null) return existing == null ? "" : existing;
        List<String> lines = historyLines(existing);
        lines.add(timestampMs + "|" + alert.type + "|" + alert.severity
                + "|" + escape(alert.detail));
        int limit = cap > 0 ? cap : HISTORY_CAP;
        while (lines.size() > limit) lines.remove(0);
        return String.join("\n", lines);
    }

    public static List<String> historyLines(String encoded) {
        List<String> out = new ArrayList<>();
        if (encoded == null || encoded.isEmpty()) return out;
        for (String line : encoded.split("\n")) {
            if (!line.trim().isEmpty()) out.add(line);
        }
        return out;
    }

    public static String historyText(String encoded, boolean arabic) {
        List<String> lines = historyLines(encoded);
        if (lines.isEmpty()) {
            return arabic
                    ? "لا توجد تنبيهات مسجلة بعد. لما المراقبة تلاحظ حاجة مهمة هتظهر هنا."
                    : "No alerts recorded yet. When monitoring notices something important it will appear here.";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = lines.size() - 1; i >= 0; i--) {
            String[] p = lines.get(i).split("\\|", -1);
            if (p.length < 4) continue;
            if (sb.length() > 0) sb.append('\n');
            sb.append("• ").append(title(p[1], arabic));
            String detail = unescape(p[3]);
            if (!detail.isEmpty()) sb.append(" — ").append(detail);
        }
        return sb.toString();
    }

    public static String title(String type, boolean arabic) {
        if (NEW_DEVICE.equals(type)) {
            return arabic ? "جهاز جديد على شبكتك" : "New device on your network";
        }
        if (ROGUE_AP.equals(type)) {
            return arabic ? "احتمال نقطة وصول مارقة — تحقق بنفسك"
                    : "Possible rogue access point — verify yourself";
        }
        if (SECURITY_DOWNGRADE.equals(type)) {
            return arabic ? "انخفض أمان شبكة معروفة" : "A known network's security dropped";
        }
        if (POSTURE_DROP.equals(type)) {
            return arabic ? "انخفضت درجة أمان شبكتك" : "Your network security score dropped";
        }
        if (NEW_OPEN_NETWORK.equals(type)) {
            return arabic ? "شبكة مفتوحة جديدة قريبة منك" : "New open network nearby";
        }
        return arabic ? "تنبيه مراقبة" : "Monitoring alert";
    }

    /** One-line plain-language summary for a notification / card. */
    public static String summaryText(List<Alert> alerts, boolean arabic) {
        if (alerts == null || alerts.isEmpty()) {
            return arabic ? "مفيش حاجة جديدة تستحق التنبيه."
                    : "Nothing new worth alerting about.";
        }
        StringBuilder sb = new StringBuilder();
        for (Alert a : alerts) {
            if (sb.length() > 0) sb.append('\n');
            sb.append("• ").append(title(a.type, arabic));
            if (!a.detail.isEmpty()) sb.append(" — ").append(a.detail);
        }
        return sb.toString();
    }

    private static String escape(String text) {
        return text == null ? "" : text.replace("\\", "\\\\")
                .replace("|", "\\p").replace("\n", "\\n");
    }

    private static String unescape(String text) {
        return text == null ? "" : text.replace("\\n", "\n")
                .replace("\\p", "|").replace("\\\\", "\\");
    }

    private static long parseLong(String text) {
        try { return Long.parseLong(text.trim()); }
        catch (Exception e) { return 0L; }
    }
}
