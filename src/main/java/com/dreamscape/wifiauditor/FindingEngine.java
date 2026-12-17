package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Advanced Intelligence: severity-classified defensive findings with evidence,
 * automatic remediation guidance, and vulnerability-class CVE references.
 * CVE references describe the known vulnerability class for the advertised
 * configuration; they do not confirm that a specific device is exploitable.
 */
public final class FindingEngine {
    private FindingEngine() {}

    public enum Severity { CRITICAL, HIGH, MEDIUM, LOW }

    public static final class Finding {
        public final Severity severity;
        public final String titleAr, titleEn;
        public final String evidence;
        public final String recommendationAr, recommendationEn;
        public final String cveReference;
        public boolean kevKnownExploited;
        public String confidenceAr = "متوسطة", confidenceEn = "Medium";
        public String impactAr = "يعتمد على إعداد الجهاز وموضعه في الشبكة.";
        public String impactEn = "Depends on device configuration and LAN position.";

        public Finding withConfidenceImpact(String confAr, String confEn,
                                            String impAr, String impEn) {
            confidenceAr = confAr; confidenceEn = confEn;
            impactAr = impAr; impactEn = impEn;
            return this;
        }

        public String confidence(boolean arabic) { return arabic ? confidenceAr : confidenceEn; }
        public String impact(boolean arabic) { return arabic ? impactAr : impactEn; }

        Finding(Severity severity, String titleAr, String titleEn, String evidence,
                String recommendationAr, String recommendationEn, String cveReference) {
            this.severity = severity;
            this.titleAr = titleAr; this.titleEn = titleEn;
            this.evidence = evidence;
            this.recommendationAr = recommendationAr; this.recommendationEn = recommendationEn;
            this.cveReference = cveReference;
        }

        public String title(boolean arabic) { return arabic ? titleAr : titleEn; }
        public String recommendation(boolean arabic) {
            return arabic ? recommendationAr : recommendationEn;
        }
        public String severityLabel(boolean arabic) {
            switch (severity) {
                case CRITICAL: return arabic ? "حرجة" : "Critical";
                case HIGH: return arabic ? "عالية" : "High";
                case MEDIUM: return arabic ? "متوسطة" : "Medium";
                default: return arabic ? "منخفضة" : "Low";
            }
        }
    }

    public static List<Finding> analyze(List<AdvancedAudit.NetworkInfo> networks,
                                        List<String> capabilitiesList) {
        List<Finding> out = new ArrayList<>();
        for (int i = 0; i < networks.size(); i++) {
            AdvancedAudit.NetworkInfo n = networks.get(i);
            String caps = i < capabilitiesList.size() && capabilitiesList.get(i) != null
                    ? capabilitiesList.get(i) : "";
            AuditEngine.Result a = AuditEngine.analyze(caps);
            String who = n.ssid.isEmpty() ? n.bssid : n.ssid + " (" + n.bssid + ")";
            String evidence = who + " • " + n.security + " • " + n.band
                    + " ch " + n.channel + " • " + n.signal + " dBm • " + caps;

            if (a.open) {
                out.add(new Finding(Severity.CRITICAL,
                        "شبكة مفتوحة بلا تشفير", "Open network with no encryption", evidence,
                        "فعّل WPA3 أو WPA2-AES فورًا وضع كلمة مرور طويلة غير شائعة.",
                        "Enable WPA3 or WPA2-AES immediately and set a long, uncommon passphrase.",
                        "No CVE — missing encryption by configuration"));
            }
            if (a.wep) {
                out.add(new Finding(Severity.CRITICAL,
                        "تشفير WEP مكسور", "Broken WEP encryption", evidence,
                        "استبدل WEP بـ WPA3 أو WPA2-AES؛ حدّث أو استبدل الجهاز إن لزم.",
                        "Replace WEP with WPA3 or WPA2-AES; update or replace the device if needed.",
                        "No single CVE — WEP protocol cryptographically broken (FMS/PTW)"));
            }
            if (a.wpa && !a.wpa2 && !a.wpa3) {
                out.add(new Finding(Severity.HIGH,
                        "WPA قديم", "Legacy WPA", evidence,
                        "رقِّ إلى WPA2-AES على الأقل، ويفضل WPA3.",
                        "Upgrade to at least WPA2-AES, preferably WPA3.",
                        "CVE-2017-13077 (KRACK class)"));
            }
            if (a.wps) {
                out.add(new Finding(Severity.HIGH,
                        "WPS معلن في الشبكة", "WPS advertised", evidence,
                        "عطّل WPS من إعدادات الراوتر، خصوصًا وضع PIN.",
                        "Disable WPS in router settings, especially PIN mode.",
                        "CVE-2011-5053 (WPS PIN brute-force class)"));
            }
            if (a.tkip) {
                out.add(new Finding(Severity.HIGH,
                        "TKIP قديم", "Obsolete TKIP cipher", evidence,
                        "اختر AES/CCMP فقط وعطّل TKIP.",
                        "Select AES/CCMP only and disable TKIP.",
                        "No single CVE — TKIP/Michael weaknesses; KRACK class CVE-2017-13077"));
            }
            if (a.transition) {
                out.add(new Finding(Severity.MEDIUM,
                        "وضع WPA2/WPA3 انتقالي", "WPA2/WPA3 transition mode", evidence,
                        "إن دعمت كل الأجهزة WPA3، فعّل WPA3 وحده وPMF المطلوب.",
                        "If every device supports WPA3, enable WPA3-only with required PMF.",
                        "CVE-2019-9494 / CVE-2019-9495 (Dragonblood SAE class); downgrade risk"));
            }
            if (a.wpa2 && !a.wpa3 && !a.enterprise && !a.open && !a.wep) {
                out.add(new Finding(Severity.MEDIUM,
                        "WPA2 بدون WPA3", "WPA2 without WPA3", evidence,
                        "حافظ على كلمة مرور طويلة، حدّث البرنامج الثابت، وفعّل WPA3 إن توفر.",
                        "Keep a long passphrase, update firmware, and enable WPA3 if available.",
                        "CVE-2017-13077 (KRACK), CVE-2020-26147 (FragAttacks) — patch status device-specific"));
            }
            if ("OWE".equals(a.security)) {
                out.add(new Finding(Severity.LOW,
                        "OWE: تشفير بلا مصادقة", "OWE: encryption without authentication", evidence,
                        "مناسب للشبكات العامة؛ للشبكة الخاصة استخدم WPA3 بكلمة مرور.",
                        "Suitable for public networks; for a private network use WPA3 with a passphrase.",
                        "No CVE — unauthenticated by design"));
            }
            if (a.wpa3 && !a.transition && !a.wps && !a.tkip) {
                out.add(new Finding(Severity.LOW,
                        "إعداد WPA3 قوي ظاهر", "Strong WPA3 configuration advertised", evidence,
                        "حافظ على تحديث البرنامج الثابت وكلمة مرور إدارة مختلفة.",
                        "Keep firmware updated and use a separate admin password.",
                        "CVE-2019-9494 (Dragonblood) — verify vendor patch"));
            }
            if (n.signal <= -80) {
                out.add(new Finding(Severity.LOW,
                        "تغطية ضعيفة جدًا", "Very weak coverage", evidence,
                        "قرّب نقطة الوصول أو أعد توجيهها، وراجع القناة والتداخل قبل إضافة مكرر.",
                        "Move or re-aim the access point and review channel/interference before adding a repeater.",
                        "No CVE — coverage issue"));
            }
        }

        int suspicious = AdvancedAudit.suspiciousCount(networks);
        if (suspicious > 0) {
            out.add(new Finding(Severity.HIGH,
                    "أسماء شبكات مكررة مشبوهة", "Suspicious duplicate SSIDs",
                    suspicious + " duplicate-SSID group(s) with mixed/open-clone security",
                    "تحقق من BSSID الرسمي لراوترك، ولا تتصل بالنسخة المفتوحة، وغيّر كلمة المرور إن اشتبهت.",
                    "Verify your router's official BSSID, do not join the open clone, and change the passphrase if in doubt.",
                    "No CVE — evil-twin / rogue AP risk"));
        }

        Collections.sort(out, (x, y) -> x.severity.ordinal() - y.severity.ordinal());
        return out;
    }

    public static int[] severityCounts(List<Finding> findings) {
        int[] counts = new int[4];
        for (Finding f : findings) counts[f.severity.ordinal()]++;
        return counts;
    }

    public static String encodeCounts(int[] counts) {
        return counts[0] + "," + counts[1] + "," + counts[2] + "," + counts[3];
    }

    public static int[] decodeCounts(String stored) {
        int[] counts = new int[4];
        if (stored == null) return counts;
        String[] parts = stored.split(",");
        for (int i = 0; i < Math.min(4, parts.length); i++) {
            try { counts[i] = Integer.parseInt(parts[i].trim()); } catch (Exception ignored) {}
        }
        return counts;
    }

    /**
     * Overall posture score 0-100 from severity counts. Transparent weights:
     * Critical -25, High -12, Medium -5, Low -1. A summary aid, not a
     * certification; the findings themselves remain the evidence.
     */
    public static int postureScore(int[] counts) {
        if (counts == null || counts.length < 4) return 100;
        int score = 100 - 25 * counts[0] - 12 * counts[1] - 5 * counts[2] - counts[3];
        return Math.max(0, Math.min(100, score));
    }

    public static String postureGrade(int score) {
        if (score >= 90) return "A";
        if (score >= 75) return "B";
        if (score >= 55) return "C";
        if (score >= 35) return "D";
        return "F";
    }

    /** Professional report section: summary, findings with evidence, test log, before/after. */
    public static String reportSection(List<Finding> findings, boolean arabic,
                                       String testLog, int[] baselineCounts) {
        int[] counts = severityCounts(findings);
        StringBuilder b = new StringBuilder();
        b.append("\n").append(arabic ? "== النتائج الاحترافية ==" : "== Professional findings ==").append("\n");
        b.append(arabic ? "حرجة" : "Critical").append(": ").append(counts[0])
                .append(" • ").append(arabic ? "عالية" : "High").append(": ").append(counts[1])
                .append(" • ").append(arabic ? "متوسطة" : "Medium").append(": ").append(counts[2])
                .append(" • ").append(arabic ? "منخفضة" : "Low").append(": ").append(counts[3]).append("\n");
        b.append(arabic
                ? "مراجع CVE تصف فئة الثغرة المعروفة للإعداد المعلن، ولا تؤكد أن جهازًا بعينه قابل للاستغلال.\n"
                : "CVE references describe the known vulnerability class for the advertised configuration; they do not confirm a specific device is exploitable.\n");
        for (Finding f : findings) {
            b.append("\n[").append(f.severityLabel(arabic)).append("] ").append(f.title(arabic)).append("\n");
            b.append(arabic ? "الدليل: " : "Evidence: ").append(f.evidence).append("\n");
            b.append(arabic ? "الإصلاح: " : "Remediation: ").append(f.recommendation(arabic)).append("\n");
            b.append(arabic ? "مرجع: " : "Reference: ").append(f.cveReference).append("\n");
            if (f.kevKnownExploited) {
                b.append(arabic
                        ? "أولوية CISA KEV: فئة ثغرة مستغلة فعليًا في الكتالوج الرسمي؛ أصلح أولًا عند انطباق المنتج والإصدار.\n"
                        : "CISA KEV priority: known-exploited vulnerability class in the official catalog; fix first when product/version applies.\n");
            }
            b.append(arabic ? "الثقة: " : "Confidence: ").append(f.confidence(arabic))
                    .append(" • ").append(arabic ? "الأثر: " : "Impact: ")
                    .append(f.impact(arabic)).append("\n");
        }
        if (testLog != null && !testLog.trim().isEmpty()) {
            b.append("\n").append(arabic ? "== سجل الاختبارات ==" : "== Test log ==").append("\n")
                    .append(testLog.trim()).append("\n");
        }
        if (baselineCounts != null) {
            b.append("\n").append(arabic ? "== مقارنة قبل الإصلاح وبعده ==" : "== Before/after remediation ==").append("\n");
            String[] labels = arabic
                    ? new String[]{"حرجة", "عالية", "متوسطة", "منخفضة"}
                    : new String[]{"Critical", "High", "Medium", "Low"};
            for (int i = 0; i < 4; i++) {
                int delta = counts[i] - baselineCounts[i];
                b.append(labels[i]).append(": ").append(baselineCounts[i])
                        .append(" -> ").append(counts[i])
                        .append(" (").append(delta > 0 ? "+" : "").append(delta).append(")\n");
            }
        }
        return b.toString();
    }
}
