package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Defensive Wi-Fi configuration analysis. No connection attempts are made. */
public final class AuditEngine {
    private AuditEngine() {}

    public static final class Result {
        public final String security;
        public final int score;
        public final boolean open;
        public final boolean wep;
        public final boolean wpa;
        public final boolean wpa2;
        public final boolean wpa3;
        public final boolean enterprise;
        public final boolean wps;
        public final boolean tkip;
        public final boolean ccmp;
        public final boolean transition;

        Result(String security, int score, boolean open, boolean wep, boolean wpa,
               boolean wpa2, boolean wpa3, boolean enterprise, boolean wps,
               boolean tkip, boolean ccmp, boolean transition) {
            this.security = security;
            this.score = score;
            this.open = open;
            this.wep = wep;
            this.wpa = wpa;
            this.wpa2 = wpa2;
            this.wpa3 = wpa3;
            this.enterprise = enterprise;
            this.wps = wps;
            this.tkip = tkip;
            this.ccmp = ccmp;
            this.transition = transition;
        }

        public boolean risky() {
            return open || wep || (wpa && !wpa2 && !wpa3) || wps || tkip || score < 60;
        }
    }

    public static Result analyze(String capabilities) {
        String caps = capabilities == null ? "" : capabilities.toUpperCase(Locale.US);
        boolean wep = caps.contains("WEP");
        // RSN is the generic Robust Security Network element used by WPA2,
        // WPA3 and OWE. It must never by itself imply WPA2: Android may report
        // WPA3-only as [RSN-SAE-CCMP] and OWE as [RSN-OWE-CCMP].
        boolean sae = caps.contains("SAE");
        boolean suiteB = caps.contains("SUITE-B") || caps.contains("SUITE_B");
        boolean wpa3 = caps.contains("WPA3") || sae || suiteB;
        boolean owe = caps.contains("OWE");
        boolean psk = caps.contains("PSK");
        boolean enterprise = caps.contains("EAP") || caps.contains("802.1X") || suiteB;
        boolean wpa2 = caps.contains("WPA2")
                || caps.contains("RSN-PSK")
                || (caps.contains("RSN-EAP") && !wpa3);
        // Some devices report WPA2 as WPA-PSK-CCMP. Treat CCMP+PSK as WPA2-class,
        // unless SAE is also present, which indicates a WPA2/WPA3 transition BSS.
        if (!wpa2 && caps.contains("WPA-PSK") && caps.contains("CCMP")) wpa2 = true;
        boolean genericRsn = caps.contains("RSN") && !wpa2 && !wpa3 && !owe && !enterprise;
        boolean wpa = caps.contains("WPA") && !wpa2 && !wpa3 && !owe;
        boolean wps = caps.contains("WPS");
        boolean tkip = caps.contains("TKIP");
        boolean ccmp = caps.contains("CCMP") || caps.contains("GCMP");
        boolean open = !wep && !wpa && !wpa2 && !wpa3 && !enterprise && !owe && !genericRsn;
        boolean transition = wpa2 && wpa3 && !enterprise;

        String security;
        int score;
        if (owe && !psk && !sae && !enterprise) {
            security = "OWE";
            score = 68;
        } else if (open) {
            security = "Open";
            score = 5;
        } else if (wep) {
            security = "WEP";
            score = 10;
        } else if (wpa3 && enterprise) {
            security = "WPA3-Enterprise";
            score = 98;
        } else if (wpa3 && transition) {
            security = "WPA2/WPA3";
            score = 88;
        } else if (wpa3) {
            security = "WPA3";
            score = 96;
        } else if (wpa2 && enterprise) {
            security = "WPA2-Enterprise";
            score = 92;
        } else if (wpa2) {
            security = "WPA2";
            score = 78;
        } else if (genericRsn) {
            security = "RSN";
            score = 80;
        } else if (enterprise) {
            security = "Enterprise";
            score = 82;
        } else {
            security = "WPA";
            score = 38;
        }

        if (ccmp && !open && !wep) score += 4;
        if (tkip) score -= 18;
        if (wps) score -= 22;
        if (transition) score -= 3;
        score = Math.max(0, Math.min(100, score));

        return new Result(security, score, open, wep, wpa, wpa2, wpa3,
                enterprise, wps, tkip, ccmp, transition);
    }

    public static String grade(int score, boolean arabic) {
        if (score >= 90) return arabic ? "ممتاز" : "Excellent";
        if (score >= 75) return arabic ? "جيد" : "Good";
        if (score >= 55) return arabic ? "متوسط" : "Fair";
        if (score >= 30) return arabic ? "ضعيف" : "Weak";
        return arabic ? "خطر" : "Critical";
    }

    public static List<String> recommendations(Result r, boolean arabic) {
        List<String> out = new ArrayList<>();
        if (r.open) out.add(arabic
                ? "الشبكة مفتوحة: فعّل WPA3 أو WPA2-AES فورًا وضع كلمة مرور قوية."
                : "This network is open. Enable WPA3 or WPA2-AES and set a strong passphrase.");
        if (r.wep) out.add(arabic
                ? "WEP مكسور عمليًا: استبدله بـ WPA3 أو WPA2-AES."
                : "WEP is effectively broken. Replace it with WPA3 or WPA2-AES.");
        if (r.wpa && !r.wpa2 && !r.wpa3) out.add(arabic
                ? "WPA القديم ضعيف: رقِّ الراوتر أو غيّر وضع الحماية إلى WPA2-AES على الأقل."
                : "Legacy WPA is weak. Upgrade the router or use at least WPA2-AES.");
        if (r.transition) out.add(arabic
                ? "وضع WPA2/WPA3 الانتقالي مناسب للتوافق، لكن WPA3 وحده أقوى إن كانت كل الأجهزة تدعمه."
                : "WPA2/WPA3 transition mode helps compatibility; WPA3-only is stronger when every device supports it.");
        if (r.tkip) out.add(arabic
                ? "TKIP قديم ويخفض الأمان والسرعة: اختر AES/CCMP فقط."
                : "TKIP is obsolete and reduces security and speed. Select AES/CCMP only.");
        if (r.wps) out.add(arabic
                ? "WPS ظاهر في الشبكة: عطّله من إعدادات الراوتر، خصوصًا وضع PIN."
                : "WPS is advertised. Disable it in router settings, especially PIN mode.");
        if (r.wpa2 && !r.wpa3 && !r.enterprise) out.add(arabic
                ? "WPA2 جيد بشرط كلمة مرور طويلة غير شائعة؛ فعّل WPA3 إن كان الراوتر يدعمه."
                : "WPA2 is sound with a long, uncommon passphrase; enable WPA3 if the router supports it.");
        if (out.isEmpty()) out.add(arabic
                ? "الإعداد الظاهر قوي. حافظ على تحديث البرنامج الثابت وكلمة مرور إدارة مختلفة."
                : "The advertised configuration looks strong. Keep firmware updated and use a separate admin password.");
        return out;
    }

    public static int channelFromFrequency(int frequencyMhz) {
        if (frequencyMhz >= 2412 && frequencyMhz <= 2472 && (frequencyMhz - 2412) % 5 == 0) {
            return (frequencyMhz - 2407) / 5;
        }
        if (frequencyMhz == 2484) return 14;
        if (frequencyMhz >= 5150 && frequencyMhz <= 5895 && (frequencyMhz - 5000) % 5 == 0) {
            return (frequencyMhz - 5000) / 5;
        }
        // 6 GHz channel 1 is centred at 5955 MHz; valid centres follow the
        // 5 MHz raster up to channel 233 at 7115 MHz.
        if (frequencyMhz >= 5955 && frequencyMhz <= 7115 && (frequencyMhz - 5955) % 5 == 0) {
            return (frequencyMhz - 5950) / 5;
        }
        return -1;
    }

    public static String band(int frequencyMhz) {
        if (frequencyMhz >= 2400 && frequencyMhz < 2500) return "2.4 GHz";
        if (frequencyMhz >= 4900 && frequencyMhz < 5925) return "5 GHz";
        if (frequencyMhz >= 5925 && frequencyMhz <= 7125) return "6 GHz";
        return "—";
    }

    public static String signalLabel(int dbm, boolean arabic) {
        if (dbm >= -50) return arabic ? "ممتازة" : "Excellent";
        if (dbm >= -60) return arabic ? "قوية" : "Strong";
        if (dbm >= -70) return arabic ? "جيدة" : "Good";
        if (dbm >= -80) return arabic ? "ضعيفة" : "Weak";
        return arabic ? "ضعيفة جدًا" : "Very weak";
    }
}
