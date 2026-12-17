package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Structured offline cybersecurity knowledge: authoritative sources turned
 * into executable checks, prioritization, and searchable guidance.
 *
 * Provenance: CISA KEV entries below were extracted 2026-12-17 from the
 * official catalog (version 2026.12.17, released 2026-12-17) at
 * cisa.gov/known-exploited-vulnerabilities-catalog. Only the small relevant
 * subset is bundled, with attribution; no third-party code is copied.
 * NIST/MITRE/OWASP/Android/Nmap material is curated defensive guidance
 * mapped to this app's own checks, not reproduced documents.
 */
public final class KnowledgeBase {
    private KnowledgeBase() {}

    public static final String RETRIEVED = "2026-12-17";
    public static final String KEV_CATALOG_VERSION = "2026.12.17";

    public static final class Source {
        public final String name, url, version, license, updateStatus;
        Source(String name, String url, String version, String license, String updateStatus) {
            this.name = name; this.url = url; this.version = version;
            this.license = license; this.updateStatus = updateStatus;
        }
    }

    public static final Source[] SOURCES = {
            new Source("NIST SP 800-153 Guidelines for Securing WLANs",
                    "https://csrc.nist.gov/pubs/sp/800/153/final",
                    "SP 800-153 (2012)", "US Government work, public domain",
                    "Curated checks bundled; reviewed " + RETRIEVED),
            new Source("NIST National Vulnerability Database",
                    "https://nvd.nist.gov/developers",
                    "NVD 2.0 API", "US Government work, public domain",
                    "Class references only; no bulk copy; reviewed " + RETRIEVED),
            new Source("MITRE ATT&CK",
                    "https://attack.mitre.org/resources/attack-data-and-tools/",
                    "Enterprise matrix", "Free use with attribution (MITRE terms)",
                    "Technique mapping curated; reviewed " + RETRIEVED),
            new Source("CISA Known Exploited Vulnerabilities",
                    "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                    "Catalog " + KEV_CATALOG_VERSION,
                    "US Government work, public domain",
                    "Relevant subset extracted " + RETRIEVED),
            new Source("OWASP Mobile Application Security",
                    "https://mas.owasp.org/",
                    "MASVS/MASTG", "CC BY-SA 4.0",
                    "Self-checks curated; reviewed " + RETRIEVED),
            new Source("Android Wi-Fi Scanning",
                    "https://developer.android.com/develop/connectivity/wifi/wifi-scan",
                    "Android Developers", "CC BY 2.5 (documentation)",
                    "Capability checks curated; reviewed " + RETRIEVED),
            new Source("Android Wi-Fi Permissions",
                    "https://developer.android.com/develop/connectivity/wifi/wifi-permissions",
                    "Android Developers", "CC BY 2.5 (documentation)",
                    "Permission checks curated; reviewed " + RETRIEVED),
            new Source("Nmap Reference",
                    "https://nmap.org/docs.html",
                    "Nmap documentation", "Reference only; no code copied",
                    "Engineering reference; reviewed " + RETRIEVED),
    };

    // ---------- CISA KEV subset (real catalog data, extracted 2026-12-17) ----------

    public static final class KevEntry {
        public final String cve, vendorProduct, name, dateAdded, dueDate, ransomware;
        public final double cvssScore;
        public final String cvssSeverity;
        KevEntry(String cve, String vendorProduct, String name,
                 String dateAdded, String dueDate, String ransomware,
                 double cvssScore, String cvssSeverity) {
            this.cve = cve; this.vendorProduct = vendorProduct; this.name = name;
            this.dateAdded = dateAdded; this.dueDate = dueDate; this.ransomware = ransomware;
            this.cvssScore = cvssScore; this.cvssSeverity = cvssSeverity;
        }
    }

    public static final KevEntry[] KEV = {
            new KevEntry("CVE-2017-0144", "Microsoft SMBv1",
                    "Microsoft SMBv1 Remote Code Execution Vulnerability",
                    "2022-02-10", "2022-08-10", "Known", 8.8, "HIGH"),
            new KevEntry("CVE-2019-0708", "Microsoft Remote Desktop Services",
                    "Microsoft Remote Desktop Services Remote Code Execution Vulnerability",
                    "2021-11-03", "2022-05-03", "Known", 9.8, "CRITICAL"),
            new KevEntry("CVE-2021-44228", "Apache Log4j2",
                    "Apache Log4j2 Remote Code Execution Vulnerability",
                    "2021-12-10", "2021-12-24", "Known", 10.0, "CRITICAL"),
            new KevEntry("CVE-2023-1389", "TP-Link Archer AX21",
                    "TP-Link Archer AX-21 Command Injection Vulnerability",
                    "2023-05-01", "2023-05-22", "Unknown", 8.8, "HIGH"),
            new KevEntry("CVE-2021-20090", "Arcadyan Buffalo Firmware",
                    "Arcadyan Buffalo Firmware Path Traversal Vulnerability",
                    "2021-11-03", "2021-11-17", "Unknown", 9.8, "CRITICAL"),
            new KevEntry("CVE-2022-30525", "Zyxel Multiple Firewalls",
                    "Zyxel Multiple Firewalls OS Command Injection Vulnerability",
                    "2022-05-16", "2022-06-06", "Unknown", 9.8, "CRITICAL"),
            new KevEntry("CVE-2023-28771", "Zyxel Multiple Firewalls",
                    "Zyxel Multiple Firewalls OS Command Injection Vulnerability",
                    "2023-05-31", "2023-06-21", "Unknown", 9.8, "CRITICAL"),
            new KevEntry("CVE-2018-13379", "Fortinet FortiOS",
                    "Fortinet FortiOS SSL VPN Path Traversal Vulnerability",
                    "2021-11-03", "2022-05-03", "Known", 9.8, "CRITICAL"),
            new KevEntry("CVE-2020-3452", "Cisco ASA and FTD",
                    "Cisco ASA and FTD Read-Only Path Traversal Vulnerability",
                    "2021-11-03", "2022-05-03", "Unknown", 7.5, "HIGH"),
            new KevEntry("CVE-2019-19781", "Citrix ADC/Gateway/SD-WAN",
                    "Citrix ADC, Gateway, and SD-WAN WANOP Appliance Code Execution Vulnerability",
                    "2021-11-03", "2022-05-03", "Known", 9.8, "CRITICAL"),
    };

    public static KevEntry kevEntry(String cve) {
        if (cve == null) return null;
        for (KevEntry entry : KEV) {
            if (entry.cve.equalsIgnoreCase(cve.trim())) return entry;
        }
        return null;
    }

    /** True only when the CVE is in the bundled verified KEV subset. */
    public static boolean isKev(String cve) { return kevEntry(cve) != null; }

    /**
     * Marks findings whose CVE class is in CISA KEV as known-exploited
     * priority. This prioritizes remediation; it still does not confirm the
     * specific device is vulnerable without product/version evidence.
     */
    public static void annotate(List<FindingEngine.Finding> findings) {
        for (FindingEngine.Finding f : findings) {
            for (KevEntry entry : KEV) {
                if (f.cveReference.contains(entry.cve)) {
                    f.kevKnownExploited = true;
                    break;
                }
            }
        }
    }

    // ---------- Searchable knowledge entries ----------

    public static final class Entry {
        public final String id, category, titleAr, titleEn, bodyAr, bodyEn, source;
        Entry(String id, String category, String titleAr, String titleEn,
              String bodyAr, String bodyEn, String source) {
            this.id = id; this.category = category;
            this.titleAr = titleAr; this.titleEn = titleEn;
            this.bodyAr = bodyAr; this.bodyEn = bodyEn; this.source = source;
        }
        public String title(boolean arabic) { return arabic ? titleAr : titleEn; }
        public String body(boolean arabic) { return arabic ? bodyAr : bodyEn; }
    }

    public static final Entry[] ENTRIES = {
            // NIST SP 800-153 WLAN guidance as executable checks
            new Entry("NIST-WLAN-1", "NIST SP 800-153",
                    "استخدم WPA3 أو WPA2-AES على الأقل", "Use WPA3 or at least WPA2-AES",
                    "فحص قابل للتنفيذ: تصنيف حماية الشبكة المتصل بها والشبكات الظاهرة. الشبكات المفتوحة وWEP وWPA القديم وTKIP نتائج عالية الخطورة.",
                    "Executable check: security classification of the connected and advertised networks. Open, WEP, legacy WPA and TKIP are high-severity findings.",
                    "NIST SP 800-153"),
            new Entry("NIST-WLAN-2", "NIST SP 800-153",
                    "عطّل WPS", "Disable WPS",
                    "فحص قابل للتنفيذ: إعلان WPS في قدرات الشبكة. WPS PIN قابل للتخمين عمليًا؛ عطّله من الراوتر.",
                    "Executable check: WPS advertised in network capabilities. WPS PIN is practically guessable; disable it on the router.",
                    "NIST SP 800-153"),
            new Entry("NIST-WLAN-3", "NIST SP 800-153",
                    "غيّر بيانات الإدارة الافتراضية وقيّد الإدارة",
                    "Change default admin credentials and restrict management",
                    "فحص قابل للتنفيذ: منافذ إدارة HTTP/HTTPS على البوابة وترويسات الأمان وشهادة TLS. لا تعرض الإدارة للإنترنت أبدًا.",
                    "Executable check: HTTP/HTTPS admin ports on the gateway, security headers, TLS certificate. Never expose management to the Internet.",
                    "NIST SP 800-153"),
            new Entry("NIST-WLAN-4", "NIST SP 800-153",
                    "افصل شبكة الضيوف والأجهزة الذكية", "Segment guest and IoT devices",
                    "إرشاد: شبكة ضيوف منفصلة وعزل عميل يقللان أثر اختراق جهاز واحد. التطبيق لا يختبر العزل بنشاط حتى لا يعطل الأجهزة.",
                    "Guidance: a separate guest network and client isolation reduce the blast radius of one compromised device. The app does not actively test isolation, to avoid disrupting devices.",
                    "NIST SP 800-153"),
            new Entry("NIST-WLAN-5", "NIST SP 800-153",
                    "حدّث البرنامج الثابت وراقب التغييرات", "Update firmware and monitor changes",
                    "فحص قابل للتنفيذ: لقطات ومقارنة أجهزة جديدة/مختفية وسجل اختبارات. حدّث الراوتر والأجهزة دوريًا.",
                    "Executable check: snapshots, new/missing device diff, test log. Update router and device firmware regularly.",
                    "NIST SP 800-153"),
            // MITRE ATT&CK defensive mapping
            new Entry("T1046", "MITRE ATT&CK",
                    "T1046 اكتشاف خدمات الشبكة", "T1046 Network Service Discovery",
                    "ملاحظة دفاعية: الخدمات المكشوفة على أجهزتك هي ما سيجده المهاجم. أغلق ما لا تحتاجه، خاصة Telnet وFTP وقواعد البيانات.",
                    "Defensive observation: exposed services on your devices are what an attacker will find. Close what you do not need, especially Telnet, FTP and databases.",
                    "MITRE ATT&CK"),
            new Entry("T1040", "MITRE ATT&CK",
                    "T1040 التنصت على الشبكة", "T1040 Network Sniffing",
                    "ملاحظة دفاعية: الشبكات المفتوحة وWEP وخدمات النص الصريح تسمح بقراءة الحركة. التشفير الحديث وHTTPS يقللان الخطر.",
                    "Defensive observation: open/WEP networks and cleartext services allow traffic reading. Modern encryption and HTTPS reduce the risk.",
                    "MITRE ATT&CK"),
            new Entry("T1557", "MITRE ATT&CK",
                    "T1557 وسيط في المنتصف / نقطة وصول شريرة",
                    "T1557 Adversary-in-the-Middle / rogue access point",
                    "ملاحظة دفاعية: SSID مكرر بBSSID مختلف مؤشر يستحق التحقق، ليس إثباتًا. قارن BSSID راوترك المعروف.",
                    "Defensive observation: a duplicated SSID with a different BSSID is an indicator to verify, not proof. Compare against your router's known BSSID.",
                    "MITRE ATT&CK"),
            new Entry("T1133", "MITRE ATT&CK",
                    "T1133 خدمات خارجية عن بُعد", "T1133 External Remote Services",
                    "ملاحظة دفاعية: RDP وVNC وVPN القديم المكشوفة أبواب دخول. قيّدها بـVPN حديث وجدار ناري وكلمات مرور قوية.",
                    "Defensive observation: exposed RDP, VNC and legacy VPN are entry doors. Restrict them behind a modern VPN, firewall and strong passwords.",
                    "MITRE ATT&CK"),
            new Entry("T1021", "MITRE ATT&CK",
                    "T1021 خدمات عن بُعد داخلية", "T1021 Remote Services",
                    "ملاحظة دفاعية: SMB وRDP وVNC داخل الشبكة تسمح بالتنقل بين الأجهزة. عطّل SMBv1 وشارك الحد الأدنى فقط.",
                    "Defensive observation: SMB, RDP and VNC inside the LAN enable movement between devices. Disable SMBv1 and share the minimum only.",
                    "MITRE ATT&CK"),
            new Entry("T1078", "MITRE ATT&CK",
                    "T1078 حسابات صالحة / افتراضية", "T1078 Valid Accounts / defaults",
                    "ملاحظة دفاعية: كلمات مرور الإدارة والكاميرات الافتراضية معروفة علنًا. غيّرها كلها وفعّل قفل المحاولات إن وجد.",
                    "Defensive observation: default admin and camera passwords are publicly known. Change them all and enable lockout where available.",
                    "MITRE ATT&CK"),
            new Entry("T1190", "MITRE ATT&CK",
                    "T1190 استغلال تطبيق مكشوف", "T1190 Exploit Public-Facing Application",
                    "ملاحظة دفاعية: خدمات الويب والإدارة المكشوفة تحتاج تحديثًا مستمرًا؛ ثغرات KEV المستغلة فعليًا لها أولوية الإصلاح القصوى.",
                    "Defensive observation: exposed web/admin services need continuous updating; CISA KEV known-exploited flaws get top remediation priority.",
                    "MITRE ATT&CK / CISA KEV"),
            // OWASP MAS self-checks
            new Entry("OWASP-MAS-1", "OWASP MAS",
                    "لا تخزين لكلمات مرور الواي فاي", "No Wi-Fi password storage",
                    "فحص ذاتي: التطبيق لا يجمع ولا يخزن كلمات مرور الشبكات؛ قوة كلمة المرور تُقيّم محليًا وQR يُولّد على الجهاز.",
                    "Self-check: the app never collects or stores network passwords; strength is evaluated locally and QR is generated on-device.",
                    "OWASP MASVS-STORAGE"),
            new Entry("OWASP-MAS-2", "OWASP MAS",
                    "حماية الشاشات الحساسة والنسخ الاحتياطي",
                    "Sensitive-screen and backup protection",
                    "فحص ذاتي: FLAG_SECURE على تبويب كلمة المرور، allowBackup=false، وusesCleartextTraffic=false في المانيفست.",
                    "Self-check: FLAG_SECURE on the password tab, allowBackup=false, usesCleartextTraffic=false in the manifest.",
                    "OWASP MASVS-PLATFORM"),
            new Entry("OWASP-MAS-3", "OWASP MAS",
                    "لا إرسال تلقائي للبيانات", "No automatic data transmission",
                    "فحص ذاتي: لا خادم ولا تحليلات ولا رفع تلقائي؛ البيانات تغادر الجهاز فقط بنسخ أو مشاركة صريحة منك.",
                    "Self-check: no server, analytics or automatic upload; data leaves the device only by your explicit copy or share.",
                    "OWASP MASVS-NETWORK"),
            // Android capability checks
            new Entry("ANDROID-1", "Android",
                    "إذن الموقع مطلوب لنتائج الفحص", "Location permission required for scan results",
                    "فحص قدرة: أندرويد 10+ يشترط ACCESS_FINE_LOCATION وخدمات موقع مفعّلة لنتائج startScan/getScanResults؛ NEARBY_WIFI_DEVICES ليست بديلًا لنتائج الفحص.",
                    "Capability check: Android 10+ requires ACCESS_FINE_LOCATION and location services on for startScan/getScanResults; NEARBY_WIFI_DEVICES is not a substitute for scan results.",
                    "Android Developers"),
            new Entry("ANDROID-2", "Android",
                    "تقييد معدل الفحص", "Wi-Fi scan throttling",
                    "فحص قدرة: أندرويد يقيّد عدد الفحوص؛ قد تظهر نتائج محفوظة. التطبيق يوضح ذلك بدل ادعاء نتائج حية.",
                    "Capability check: Android throttles scan frequency; cached results may be shown. The app says so instead of claiming live results.",
                    "Android Developers"),
            new Entry("ANDROID-3", "Android",
                    "لا وضع مراقبة ولا حقن حزم", "No monitor mode or packet injection",
                    "حد نظام: أجهزة أندرويد العادية لا توفر monitor mode أو حقن حزم أو عناوين MAC كاملة للأجهزة الأخرى؛ التطبيق لا يعد بها.",
                    "Platform limit: ordinary Android devices offer no monitor mode, packet injection, or full MAC visibility of other devices; the app does not promise them.",
                    "Android Developers / Nmap reference"),
            new Entry("NMAP-REF", "Nmap",
                    "مرجع هندسة اكتشاف الشبكات", "Network discovery engineering reference",
                    "يُستخدم توثيق Nmap مرجعًا لمفاهيم فحص الاتصال والمهلات والتزامن، لا افتراضًا لقدرات حزم خام على أندرويد. فحصنا اتصال TCP فقط بمهلة 300ms وحد تزامن 48.",
                    "Nmap documentation is used as a reference for connect-scan, timeout and concurrency concepts, not as an assumption of raw-packet capability on Android. Our scan is TCP connect only, 300ms timeout, concurrency cap 48.",
                    "Nmap documentation"),
    };

    /** Offline search across titles, bodies, categories and KEV entries. */
    public static List<Entry> search(String query) {
        List<Entry> out = new ArrayList<>();
        if (query == null || query.trim().isEmpty()) return out;
        String q = query.trim().toLowerCase(Locale.US);
        for (Entry entry : ENTRIES) {
            String haystack = (entry.id + " " + entry.category + " " + entry.titleEn + " "
                    + entry.bodyEn + " " + entry.titleAr + " " + entry.bodyAr)
                    .toLowerCase(Locale.US);
            if (haystack.contains(q)) out.add(entry);
        }
        for (KevEntry kev : KEV) {
            String haystack = (kev.cve + " " + kev.vendorProduct + " " + kev.name)
                    .toLowerCase(Locale.US);
            if (haystack.contains(q)) {
                out.add(new Entry(kev.cve, "CISA KEV",
                        "ثغرة مستغلة فعليًا: " + kev.cve,
                        "Known exploited: " + kev.cve,
                        kev.vendorProduct + " — " + kev.name + " • CVSS v3.1 (NVD): "
                                + kev.cvssScore + " " + kev.cvssSeverity + " • أُضيفت " + kev.dateAdded
                                + " • فدية معروفة: " + kev.ransomware
                                + ". أولوية إصلاح قصوى عند انطباق المنتج والإصدار؛ وجود منفذ مفتوح وحده لا يؤكد الإصابة.",
                        kev.vendorProduct + " — " + kev.name + " • CVSS v3.1 (NVD): "
                                + kev.cvssScore + " " + kev.cvssSeverity + " • added " + kev.dateAdded
                                + " • known ransomware use: " + kev.ransomware
                                + ". Top remediation priority when product/version applies; an open port alone does not confirm compromise.",
                        "CISA KEV catalog " + KEV_CATALOG_VERSION));
            }
        }
        return out;
    }

    // ---------- NIST executable checklist ----------

    public static final class CheckContext {
        public String connectedSecurity = "";   // e.g. WPA3, WPA2, Open
        public boolean wpsAdvertised;
        public boolean upnpAnswered;
        public boolean httpAdminOpen;
        public boolean httpsAdminOpen;
        public boolean dnsAnswered;
        public boolean dnsChecked;
        public boolean globalIpv6;
        public boolean reconRun;
        public boolean scanRun;
    }

    public static final class CheckResult {
        public final String id, titleAr, titleEn, evidenceAr, evidenceEn;
        public final String status; // PASS / FAIL / UNKNOWN
        CheckResult(String id, String status, String titleAr, String titleEn,
                    String evidenceAr, String evidenceEn) {
            this.id = id; this.status = status;
            this.titleAr = titleAr; this.titleEn = titleEn;
            this.evidenceAr = evidenceAr; this.evidenceEn = evidenceEn;
        }
        public String title(boolean arabic) { return arabic ? titleAr : titleEn; }
        public String evidence(boolean arabic) { return arabic ? evidenceAr : evidenceEn; }
    }

    /** NIST SP 800-153 recommendations as evidence-based executable checks. */
    public static List<CheckResult> nistChecks(CheckContext ctx) {
        List<CheckResult> out = new ArrayList<>();
        boolean strongCrypto = ctx.connectedSecurity.contains("WPA3")
                || ctx.connectedSecurity.contains("WPA2");
        out.add(new CheckResult("NIST-WLAN-1",
                !ctx.scanRun || ctx.connectedSecurity.isEmpty() ? "UNKNOWN"
                        : strongCrypto ? "PASS" : "FAIL",
                "تشفير قوي WPA3/WPA2-AES", "Strong encryption WPA3/WPA2-AES",
                ctx.connectedSecurity.isEmpty() ? "لا شبكة متصلة مصنفة بعد"
                        : "حماية الشبكة المتصل بها: " + ctx.connectedSecurity,
                ctx.connectedSecurity.isEmpty() ? "No classified connected network yet"
                        : "Connected network security: " + ctx.connectedSecurity));
        out.add(new CheckResult("NIST-WLAN-2",
                !ctx.scanRun ? "UNKNOWN" : ctx.wpsAdvertised ? "FAIL" : "PASS",
                "WPS معطّل", "WPS disabled",
                ctx.wpsAdvertised ? "WPS معلن في شبكة ظاهرة" : "لا إعلان WPS في النتائج الحالية",
                ctx.wpsAdvertised ? "WPS advertised on a visible network"
                        : "No WPS advertisement in current results"));
        out.add(new CheckResult("NIST-WLAN-3",
                !ctx.reconRun ? "UNKNOWN" : ctx.httpAdminOpen ? "FAIL" : "PASS",
                "إدارة مشفرة فقط", "Encrypted management only",
                ctx.httpAdminOpen ? "إدارة HTTP مفتوحة على البوابة"
                        : ctx.httpsAdminOpen ? "إدارة HTTPS فقط" : "لا إدارة مكشوفة من المنافذ المفحوصة",
                ctx.httpAdminOpen ? "HTTP admin open on the gateway"
                        : ctx.httpsAdminOpen ? "HTTPS admin only"
                        : "No exposed admin on checked ports"));
        out.add(new CheckResult("NIST-UPNP",
                !ctx.reconRun ? "UNKNOWN" : ctx.upnpAnswered ? "FAIL" : "PASS",
                "UPnP معطّل", "UPnP disabled",
                ctx.upnpAnswered ? "UPnP يرد على SSDP" : "لا رد SSDP",
                ctx.upnpAnswered ? "UPnP answers SSDP" : "No SSDP answer"));
        out.add(new CheckResult("NIST-DNS",
                !ctx.dnsChecked ? "UNKNOWN" : ctx.dnsAnswered ? "PASS" : "FAIL",
                "DNS يعمل وموثوق", "Working, trusted DNS",
                ctx.dnsAnswered ? "خادم DNS يرد" : "خادم DNS لا يرد أو لم يُفحص",
                ctx.dnsAnswered ? "DNS server answers" : "DNS server silent or unchecked"));
        out.add(new CheckResult("NIST-IPV6",
                ctx.globalIpv6 ? "FAIL" : "PASS",
                "جدار IPv6 الناري", "IPv6 firewall",
                ctx.globalIpv6 ? "عنوان IPv6 عام ظاهر؛ تأكد من جدار الراوتر"
                        : "لا عنوان IPv6 عام ظاهر",
                ctx.globalIpv6 ? "Global IPv6 visible; verify router firewall"
                        : "No global IPv6 visible"));
        return out;
    }
}
