package com.dreamscape.wifiauditor;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Named professional screens (Master Order 4.0 section I). Each screen maps
 *  to a real, functional section of the existing tabs; the hub in the
 *  Analyze tab navigates to the tab and scrolls to the section anchor.
 *  No decorative screens: every entry opens working controls. */
public final class ScreenDirectory {
    public static final class Screen {
        public final String id, english, arabic, anchor;
        public final int tab;
        Screen(String id, String en, String ar, int tab, String anchor) {
            this.id = id; this.english = en; this.arabic = ar;
            this.tab = tab; this.anchor = anchor;
        }
        public String title(boolean arabicUi) { return arabicUi ? arabic : english; }
    }

    public static final List<Screen> SCREENS = Collections.unmodifiableList(Arrays.asList(
        new Screen("dashboard", "Dashboard", "لوحة المعلومات", 1, "dashboard"),
        new Screen("wireless-analyzer", "Wireless Analyzer", "محلل الشبكات اللاسلكية", 0, "wireless"),
        new Screen("network-map", "Network Map", "خريطة الشبكة", 5, "recon"),
        new Screen("device-inventory", "Device Inventory", "جرد الأجهزة", 5, "device-fingerprint"),
        new Screen("port-scanner", "Port Scanner", "فاحص المنافذ", 1, "admin-tools"),
        new Screen("vulnerability-center", "Vulnerability Center", "مركز الثغرات", 1, "knowledge"),
        new Screen("router-audit", "Router Audit", "تدقيق الراوتر", 5, "connection"),
        new Screen("dns-security", "DNS Security", "أمان DNS", 1, "admin-tools"),
        new Screen("tls-analyzer", "TLS Analyzer", "محلل TLS", 5, "recon"),
        new Screen("authorized-testing", "Authorized Testing", "الاختبار المصرح به", 1, "pentest-workflow"),
        new Screen("monitoring", "Monitoring", "المراقبة والمسح الميداني", 2, "monitoring"),
        new Screen("reports", "Reports", "التقارير", 4, "reports"),
        new Screen("scan-history", "Scan History", "سجل الفحص", 7, "history"),
        new Screen("settings", "Settings", "الإعدادات والخصوصية", 7, "settings")
    ));

    public static Screen byId(String id) {
        if (id == null) return null;
        for (Screen s : SCREENS) if (s.id.equals(id)) return s;
        return null;
    }
    private ScreenDirectory() {}
}
