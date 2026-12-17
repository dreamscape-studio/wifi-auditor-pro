package com.dreamscape.wifiauditor;

import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Data &amp; trust (v4.8.0, parity stage 19): a plain-language inventory of
 * everything the app stores on the device, honest permission explanations,
 * and a local-only error log. Pure logic, no Android dependencies, so it is
 * unit-tested on the JVM. Nothing here sends data anywhere; export and
 * deletion are explicit user actions in the UI.
 */
public final class DataTrust {
    private DataTrust() {}

    public static final String SETTINGS = "settings";
    public static final String HISTORY = "history";
    public static final String DEVICES = "devices";
    public static final String SURVEY = "survey";
    public static final String BASELINES = "baselines";
    public static final String LOGS = "logs";
    public static final String OTHER = "other";

    /** Category for one stored preference key. Unknown keys are OTHER,
     *  never silently hidden from the dashboard. */
    public static String classify(String key) {
        if (key == null) return OTHER;
        if (key.equals("error_log") || key.equals("audit_log")) return LOGS;
        if (key.equals("scan_history") || key.equals("latency_history")
                || key.equals("monitor_history")) return HISTORY;
        if (key.equals("device_registry") || key.equals("known_devices")
                || key.startsWith("recon_")) return DEVICES;
        if (key.startsWith("survey_")) return SURVEY;
        if (key.startsWith("baseline") || key.startsWith("snapshot_")
                || key.startsWith("wireless_baseline")) return BASELINES;
        if (key.equals("arabic") || key.equals("light_theme") || key.equals("pro_mode")
                || key.equals("sort_mode") || key.equals("onboarding_seen")
                || key.equals("permission_explained") || key.equals("pentest_engagement")
                || key.startsWith("check_") || key.startsWith("monitor_")) return SETTINGS;
        return OTHER;
    }

    public static final class CategoryStat {
        public final String category;
        public int keys;
        public long approxBytes;
        CategoryStat(String category) { this.category = category; }
    }

    /** Per-category key counts and approximate stored size (UTF-8 bytes of
     *  string values; 8 bytes for other scalar types). Only categories
     *  that actually hold data are returned, in a stable order. */
    public static List<CategoryStat> summarize(Map<String, ?> values) {
        String[] order = {SETTINGS, HISTORY, DEVICES, SURVEY, BASELINES, LOGS, OTHER};
        Map<String, CategoryStat> byCategory = new LinkedHashMap<>();
        for (String c : order) byCategory.put(c, new CategoryStat(c));
        if (values != null) {
            for (Map.Entry<String, ?> e : values.entrySet()) {
                CategoryStat stat = byCategory.get(classify(e.getKey()));
                stat.keys++;
                Object v = e.getValue();
                stat.approxBytes += v instanceof String
                        ? ((String) v).getBytes(Charset.forName("UTF-8")).length : 8;
            }
        }
        List<CategoryStat> out = new ArrayList<>();
        for (CategoryStat s : byCategory.values()) if (s.keys > 0) out.add(s);
        return out;
    }

    public static long totalBytes(List<CategoryStat> stats) {
        long total = 0;
        if (stats != null) for (CategoryStat s : stats) total += s.approxBytes;
        return total;
    }

    public static String categoryLabel(String category, boolean arabic) {
        if (SETTINGS.equals(category)) return arabic ? "الإعدادات" : "Settings";
        if (HISTORY.equals(category)) return arabic ? "سجل الفحص وزمن الاستجابة" : "Scan & latency history";
        if (DEVICES.equals(category)) return arabic ? "الأجهزة المعروفة" : "Known devices";
        if (SURVEY.equals(category)) return arabic ? "مسح التغطية" : "Coverage survey";
        if (BASELINES.equals(category)) return arabic ? "خطوط الأساس للمقارنة" : "Comparison baselines";
        if (LOGS.equals(category)) return arabic ? "سجل الأخطاء المحلي" : "Local error log";
        return arabic ? "بيانات أخرى" : "Other data";
    }

    /** Dashboard text: what is stored, how much, and the local-only
     *  guarantee. Empty state is explicit. */
    public static String dashboardText(Map<String, ?> values, boolean arabic) {
        List<CategoryStat> stats = summarize(values);
        StringBuilder sb = new StringBuilder();
        if (stats.isEmpty()) {
            sb.append(arabic ? "لا توجد بيانات محفوظة بعد." : "No stored data yet.");
        } else {
            for (CategoryStat s : stats) {
                if (sb.length() > 0) sb.append('\n');
                sb.append("• ").append(categoryLabel(s.category, arabic))
                        .append(": ").append(s.keys)
                        .append(arabic ? " عنصر، حوالي " : " item(s), about ")
                        .append(s.approxBytes).append(arabic ? " بايت" : " bytes");
            }
            sb.append('\n').append(arabic ? "الإجمالي التقريبي: " : "Approximate total: ")
                    .append(totalBytes(stats)).append(arabic ? " بايت" : " bytes");
        }
        sb.append('\n').append(arabic
                ? "كل البيانات على جهازك فقط: لا حساب، لا خادم، لا إرسال تلقائي، وكلمة مرور الواي فاي لا تُحفظ أبدًا. لا تخرج البيانات إلا إذا صدّرتها أو شاركتها بنفسك."
                : "Everything stays on your device: no account, no server, no automatic sending, and your Wi-Fi password is never stored. Data leaves only if you export or share it yourself.");
        return sb.toString();
    }

    /** Every permission the app declares, with why it exists. Keep in sync
     *  with AndroidManifest.xml. */
    public static String[][] permissions() {
        return new String[][]{
            {"ACCESS_WIFI_STATE", "قراءة حالة الواي فاي ونتائج الفحص", "Read Wi-Fi state and scan results"},
            {"CHANGE_WIFI_STATE", "طلب فحص واي فاي جديد", "Request a new Wi-Fi scan"},
            {"ACCESS_FINE_LOCATION", "أندرويد يشترطه لقراءة نتائج فحص الواي فاي؛ لا يُستخدم لتتبع موقعك ولا يُرسل لأي مكان",
                "Android requires it to read Wi-Fi scan results; it is not used to track you and is never sent anywhere"},
            {"INTERNET", "أندرويد يشترطه لأي اتصال شبكي، ونستخدمه فقط لفحوصات شبكتك المحلية المصرح بها؛ لا يوجد خادم",
                "Android requires it for any socket; used only for authorized checks on your local network. There is no server"},
            {"ACCESS_NETWORK_STATE", "معرفة الشبكة المتصلة حاليًا", "See the currently connected network"},
            {"POST_NOTIFICATIONS", "إرسال تنبيهات المراقبة اللي إنت فعّلتها بنفسك (جهاز جديد، شبكة مارقة محتملة)؛ تقدر توقفها أي وقت",
                "Send the monitoring alerts you enabled yourself (new device, possible rogue AP); you can turn them off anytime"},
            {"CHANGE_WIFI_MULTICAST_STATE", "استقبال ردود اكتشاف الأجهزة على شبكتك المحلية (mDNS/SSDP)",
                "Receive local device-discovery replies (mDNS/SSDP) on your network"},
        };
    }

    public static String permissionText(boolean arabic) {
        StringBuilder sb = new StringBuilder();
        for (String[] p : permissions()) {
            if (sb.length() > 0) sb.append('\n');
            sb.append("• ").append(p[0]).append(" — ").append(arabic ? p[1] : p[2]);
        }
        return sb.toString();
    }

    // ---- Local error log -------------------------------------------------
    // One line per entry: timestampMs|thread|exceptionClass|message
    // Message is redacted (IPs/MACs removed) and escaped before storage.

    public static final int ERROR_LOG_CAP = 20;

    public static String redact(String text) {
        if (text == null) return "";
        return text
                .replaceAll("(?i)\\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\\b", "[mac]")
                .replaceAll("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b", "[ip]");
    }

    private static String escape(String text) {
        return redact(text).replace("\\", "\\\\").replace("|", "\\|")
                .replace("\n", "\\n").replace("\r", "");
    }

    /** Append one error, keeping only the newest {@code cap} entries. */
    public static String appendError(String existing, long timestampMs, String thread,
                                     String exceptionClass, String message, int cap) {
        String line = timestampMs + "|" + escape(thread == null ? "" : thread) + "|"
                + escape(exceptionClass == null ? "Error" : exceptionClass) + "|"
                + escape(message == null ? "" : message);
        List<String> lines = errorLines(existing);
        lines.add(line);
        int keep = Math.max(1, cap);
        while (lines.size() > keep) lines.remove(0);
        StringBuilder sb = new StringBuilder();
        for (String l : lines) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(l);
        }
        return sb.toString();
    }

    public static List<String> errorLines(String encoded) {
        List<String> out = new ArrayList<>();
        if (encoded == null || encoded.trim().isEmpty()) return out;
        for (String line : encoded.split("\n")) {
            if (!line.trim().isEmpty()) out.add(line);
        }
        return out;
    }

    /** Human-readable log for the viewer; explicit empty state. */
    public static String errorLogText(String encoded, boolean arabic) {
        List<String> lines = errorLines(encoded);
        if (lines.isEmpty()) {
            return arabic ? "لا توجد أخطاء مسجلة. السجل محلي على جهازك فقط ولا يُرسل لأي مكان."
                    : "No errors recorded. The log is local to your device and is never sent anywhere.";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = lines.size() - 1; i >= 0; i--) {
            String[] parts = lines.get(i).split("\\|", 4);
            if (sb.length() > 0) sb.append("\n\n");
            if (parts.length == 4) {
                sb.append(new java.util.Date(parseLong(parts[0]))).append('\n')
                        .append(parts[2].replace("\\|", "|"));
                String msg = parts[3].replace("\\n", "\n").replace("\\|", "|");
                if (!msg.isEmpty()) sb.append(": ").append(msg);
            } else {
                sb.append(lines.get(i));
            }
        }
        return sb.toString();
    }

    private static long parseLong(String text) {
        try { return Long.parseLong(text.trim()); } catch (Exception e) { return 0L; }
    }
}
