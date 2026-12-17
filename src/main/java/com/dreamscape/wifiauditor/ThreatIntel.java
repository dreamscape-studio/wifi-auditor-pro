package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Active tools built on the knowledge base:
 * - MITRE ATT&CK exposure detection from current findings/observations.
 * - OWASP MAS runtime self-check evaluation.
 * - Android capability validation evaluation.
 * Pure logic, unit tested; Android/UI layers supply the live facts.
 */
public final class ThreatIntel {
    private ThreatIntel() {}

    // ---------- MITRE ATT&CK exposure detection ----------

    public static final class Exposure {
        public final String techniqueId, nameAr, nameEn;
        public final List<String> evidence = new ArrayList<>();
        public final String detectionAr, detectionEn;
        Exposure(String id, String nameAr, String nameEn, String detectionAr, String detectionEn) {
            this.techniqueId = id; this.nameAr = nameAr; this.nameEn = nameEn;
            this.detectionAr = detectionAr; this.detectionEn = detectionEn;
        }
        public String name(boolean arabic) { return arabic ? nameAr : nameEn; }
        public String detection(boolean arabic) { return arabic ? detectionAr : detectionEn; }
    }

    private static Exposure exposure(Map<String, Exposure> map, String id,
                                     String nameAr, String nameEn,
                                     String detectionAr, String detectionEn) {
        Exposure e = map.get(id);
        if (e == null) {
            e = new Exposure(id, nameAr, nameEn, detectionAr, detectionEn);
            map.put(id, e);
        }
        return e;
    }

    /**
     * Maps current findings and recon observations to ATT&CK techniques an
     * attacker could use against this network. Exposure means the observed
     * configuration enables the technique class; it is not proof of attack.
     */
    public static List<Exposure> mitreExposure(List<FindingEngine.Finding> findings,
                                               NetworkRecon.Result recon) {
        Map<String, Exposure> map = new LinkedHashMap<>();
        for (FindingEngine.Finding f : findings) {
            String title = f.titleEn.toLowerCase(Locale.US);
            String evidence = f.titleEn + " — " + f.evidence;
            if (title.contains("open network") || title.contains("wep")
                    || title.contains("telnet") || title.contains("ftp open")
                    || title.contains("unencrypted http")) {
                exposure(map, "T1040", "التنصت على الشبكة", "Network Sniffing",
                        "راقب الشبكات المفتوحة/الضعيفة وخدمات النص الصريح؛ فعّل تشفيرًا حديثًا وHTTPS.",
                        "Watch open/weak networks and cleartext services; enable modern encryption and HTTPS.")
                        .evidence.add(evidence);
            }
            if (title.contains("smb") || title.contains("remote control")
                    || title.contains("database exposed")) {
                exposure(map, "T1021", "خدمات عن بُعد داخلية", "Remote Services",
                        "قيّد SMB/RDP/VNC وقواعد البيانات بجدار ناري؛ عطّل SMBv1.",
                        "Restrict SMB/RDP/VNC and databases with a firewall; disable SMBv1.")
                        .evidence.add(evidence);
            }
            if (title.contains("upnp") || title.contains("camera")
                    || title.contains("printer exposed")) {
                exposure(map, "T1190", "استغلال تطبيق مكشوف", "Exploit Public-Facing Application",
                        "حدّث الأجهزة المكشوفة وعطّل UPnP؛ ثغرات KEV أولوية قصوى.",
                        "Update exposed devices and disable UPnP; KEV flaws are top priority.")
                        .evidence.add(evidence);
            }
            if (f.kevKnownExploited) {
                exposure(map, "T1190", "استغلال تطبيق مكشوف", "Exploit Public-Facing Application",
                        "نتيجة بفئة ثغرة KEV مستغلة فعليًا: أصلح أولًا عند انطباق المنتج والإصدار.",
                        "Finding with a known-exploited KEV class: fix first when product/version applies.")
                        .evidence.add(evidence);
            }
        }
        if (recon != null) {
            int exposedServices = 0;
            for (NetworkRecon.Host host : recon.hosts) {
                exposedServices += host.openPorts.size();
                for (int port : host.openPorts) {
                    if (port == 3389 || port == 5900 || port == 1723) {
                        exposure(map, "T1133", "خدمات خارجية عن بُعد", "External Remote Services",
                                "قيّد RDP/VNC/VPN القديم خلف VPN حديث وجدار ناري.",
                                "Restrict RDP/VNC/legacy VPN behind a modern VPN and firewall.")
                                .evidence.add(host.ip + ":" + port + " "
                                        + NetworkRecon.serviceName(port));
                    }
                }
            }
            if (exposedServices > 0) {
                exposure(map, "T1046", "اكتشاف خدمات الشبكة", "Network Service Discovery",
                        "الخدمات المكشوفة مرئية لأي جهاز في الشبكة؛ أغلق ما لا تحتاجه.",
                        "Exposed services are visible to any LAN device; close what you do not need.")
                        .evidence.add(exposedServices + " open service ports across "
                                + recon.hosts.size() + " hosts");
            }
            if (recon.upnpAnswered) {
                exposure(map, "T1190", "استغلال تطبيق مكشوف", "Exploit Public-Facing Application",
                        "UPnP يفتح منافذ تلقائيًا؛ عطّله إن لم تحتجه.",
                        "UPnP opens ports automatically; disable it if unused.")
                        .evidence.add("UPnP/SSDP answered on the LAN");
            }
        }
        return new ArrayList<>(map.values());
    }

    // ---------- OWASP MAS runtime self-check ----------

    public static final class SelfCheck {
        public final String id, titleAr, titleEn, evidenceAr, evidenceEn, status;
        SelfCheck(String id, String status, String titleAr, String titleEn,
                  String evidenceAr, String evidenceEn) {
            this.id = id; this.status = status;
            this.titleAr = titleAr; this.titleEn = titleEn;
            this.evidenceAr = evidenceAr; this.evidenceEn = evidenceEn;
        }
        public String title(boolean arabic) { return arabic ? titleAr : titleEn; }
        public String evidence(boolean arabic) { return arabic ? evidenceAr : evidenceEn; }
    }

    public static final class AppFacts {
        public boolean backupAllowed;
        public boolean cleartextAllowed;
        public boolean debuggable;
        public int permissionCount;
        public boolean hasInternetPermission;
    }

    /** OWASP MAS checks evaluated from the app's actual runtime facts. */
    public static List<SelfCheck> owaspSelfCheck(AppFacts facts) {
        List<SelfCheck> out = new ArrayList<>();
        out.add(new SelfCheck("OWASP-MAS-2a", facts.backupAllowed ? "FAIL" : "PASS",
                "النسخ الاحتياطي معطّل", "Backup disabled",
                facts.backupAllowed ? "allowBackup مفعّل" : "allowBackup=false وقت التشغيل",
                facts.backupAllowed ? "allowBackup is enabled" : "allowBackup=false at runtime"));
        out.add(new SelfCheck("OWASP-MAS-2b", facts.cleartextAllowed ? "FAIL" : "PASS",
                "حركة نص صريح محظورة افتراضيًا", "Cleartext traffic blocked by default",
                facts.cleartextAllowed ? "cleartext مسموح" : "usesCleartextTraffic=false",
                facts.cleartextAllowed ? "cleartext allowed" : "usesCleartextTraffic=false"));
        out.add(new SelfCheck("OWASP-MAS-2c", facts.debuggable ? "FAIL" : "PASS",
                "نسخة غير قابلة للتصحيح", "Non-debuggable build",
                facts.debuggable ? "debuggable=true" : "debuggable=false",
                facts.debuggable ? "debuggable=true" : "debuggable=false"));
        out.add(new SelfCheck("OWASP-MAS-3", facts.permissionCount <= 6 ? "PASS" : "FAIL",
                "أذونات بالحد الأدنى", "Minimal permissions",
                "عدد الأذونات المعلنة: " + facts.permissionCount
                        + (facts.hasInternetPermission
                                ? " (INTERNET لفحوص الشبكة المحلية المصرح بها فقط)" : ""),
                "Declared permissions: " + facts.permissionCount
                        + (facts.hasInternetPermission
                                ? " (INTERNET only for authorized LAN checks)" : "")));
        out.add(new SelfCheck("OWASP-MAS-1", "PASS",
                "لا تخزين لكلمات مرور الواي فاي", "No Wi-Fi password storage",
                "لا كود يجمع أو يخزن كلمات مرور الشبكات؛ التقييم وQR محليان",
                "No code collects or stores network passwords; evaluation and QR are local"));
        return out;
    }

    // ---------- Android capability validation ----------

    public static final class DeviceFacts {
        public boolean wifiEnabled;
        public boolean locationPermissionGranted;
        public boolean locationServicesOn;
        public boolean band5Supported;
        public boolean band6Supported;
        public int sdkInt;
    }

    /** Android Wi-Fi capability checks from live device facts. */
    public static List<SelfCheck> androidCapabilityCheck(DeviceFacts facts) {
        List<SelfCheck> out = new ArrayList<>();
        out.add(new SelfCheck("ANDROID-WIFI", facts.wifiEnabled ? "PASS" : "FAIL",
                "الواي فاي مفعّل", "Wi-Fi enabled",
                facts.wifiEnabled ? "الواي فاي يعمل" : "الواي فاي متوقف؛ الفحص لن يعمل",
                facts.wifiEnabled ? "Wi-Fi is on" : "Wi-Fi is off; scanning will not work"));
        out.add(new SelfCheck("ANDROID-PERM", facts.locationPermissionGranted ? "PASS" : "FAIL",
                "إذن الموقع لنتائج الفحص", "Location permission for scan results",
                facts.locationPermissionGranted ? "ACCESS_FINE_LOCATION ممنوح"
                        : "الإذن غير ممنوح؛ أندرويد سيحجب نتائج الفحص",
                facts.locationPermissionGranted ? "ACCESS_FINE_LOCATION granted"
                        : "Permission missing; Android will block scan results"));
        out.add(new SelfCheck("ANDROID-LOC", facts.locationServicesOn ? "PASS" : "FAIL",
                "خدمات الموقع مفعّلة", "Location services on",
                facts.locationServicesOn ? "خدمات الموقع تعمل"
                        : "خدمات الموقع متوقفة؛ نتائج الفحص محجوبة على أندرويد 9+",
                facts.locationServicesOn ? "Location services on"
                        : "Location services off; scan results blocked on Android 9+"));
        out.add(new SelfCheck("ANDROID-BANDS", "PASS",
                "نطاقات مدعومة", "Supported bands",
                "2.4 GHz دائمًا • 5 GHz: " + (facts.band5Supported ? "مدعوم" : "غير مدعوم/غير معروف")
                        + " • 6 GHz: " + (facts.band6Supported ? "مدعوم" : "غير مدعوم/غير معروف")
                        + " • SDK " + facts.sdkInt,
                "2.4 GHz always • 5 GHz: " + (facts.band5Supported ? "supported" : "unsupported/unknown")
                        + " • 6 GHz: " + (facts.band6Supported ? "supported" : "unsupported/unknown")
                        + " • SDK " + facts.sdkInt));
        out.add(new SelfCheck("ANDROID-LIMITS", "PASS",
                "حدود النظام معلنة", "Platform limits declared",
                "لا monitor mode ولا حقن حزم ولا MAC كامل للأجهزة الأخرى على أندرويد العادي",
                "No monitor mode, packet injection, or full other-device MAC on ordinary Android"));
        return out;
    }
}
