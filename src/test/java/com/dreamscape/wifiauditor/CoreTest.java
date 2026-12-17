package com.dreamscape.wifiauditor;

public class CoreTest {
    private static int passed = 0;

    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError("FAILED: " + name);
        passed++;
System.out.println("PASS " + name);
    }

    public static void main(String[] args) {
        check(AuditEngine.analyze("[ESS]").open, "open network detected");
        check(AuditEngine.analyze("[WEP][ESS]").score <= 15, "WEP critical");
        check(AuditEngine.analyze("[WPA2-PSK-CCMP][ESS]").security.equals("WPA2"), "WPA2 detected");
        check(AuditEngine.analyze("[WPA3-SAE-CCMP][ESS]").score >= 95, "WPA3 strong");
        check(AuditEngine.analyze("[WPA2-PSK-CCMP][WPA3-SAE-CCMP][ESS]").transition, "transition detected");
        check(AuditEngine.analyze("[WPA2-PSK-CCMP][WPS][ESS]").wps, "WPS warning detected");
        check(AuditEngine.analyze("[WPA2-PSK-TKIP][ESS]").score < AuditEngine.analyze("[WPA2-PSK-CCMP][ESS]").score,
                "TKIP penalized");
        check(AuditEngine.channelFromFrequency(2412) == 1, "2.4 GHz channel 1");
        check(AuditEngine.channelFromFrequency(2437) == 6, "2.4 GHz channel 6");
        check(AuditEngine.channelFromFrequency(5180) == 36, "5 GHz channel 36");
        check(AuditEngine.band(5955).equals("6 GHz"), "6 GHz band");

        check(PasswordStrength.evaluate("password123", false).score <= 10, "common password rejected");
        check(PasswordStrength.evaluate("01001234567", false).score <= 42, "phone-like password weak");
        check(PasswordStrength.evaluate("Amber-Harbor-Cedar-Orbit-42!", false).score >= 85,
                "long passphrase strong");
        check(PasswordStrength.evaluate("", true).score == 0, "empty password zero");

        check(VendorDb.recordCount() > 10000, "vendor database loaded");
        String vendor = VendorDb.lookup("00:0C:42:00:00:01");
        check(vendor.toLowerCase().contains("mikrotik"), "MikroTik OUI lookup: " + vendor);
        check(VendorDb.lookup("FF:FF:FF:00:00:01").startsWith("Unknown"), "unknown/local OUI handled");
        check(AuditEngine.analyze("[OWE][ESS]").security.equals("OWE"), "OWE detected");

        java.util.List<AdvancedAudit.NetworkInfo> nets = java.util.Arrays.asList(
                new AdvancedAudit.NetworkInfo("Home", "AA:AA:AA:00:00:01", "TP-Link", "WPA3", 96, "5 GHz", 36, 5180, -45),
                new AdvancedAudit.NetworkInfo("Home", "BB:BB:BB:00:00:02", "Unknown", "Open", 5, "2.4 GHz", 6, 2437, -40),
                new AdvancedAudit.NetworkInfo("Office", "CC:CC:CC:00:00:03", "Cisco", "WPA2", 82, "5 GHz", 44, 5220, -60));
        check(AdvancedAudit.suspiciousCount(nets) == 1, "open clone SSID flagged");
        check(AdvancedAudit.toCsv(nets).contains("\"Home\",\"AA:AA:AA:00:00:01\""), "CSV export");
        check(AdvancedAudit.toJson(nets, "2026-12-17").contains("\"security\": \"WPA3\""), "JSON export");
        java.util.List<AdvancedAudit.NetworkInfo> formula = java.util.Collections.singletonList(
                new AdvancedAudit.NetworkInfo("=2+2", "AA:AA:AA:00:00:09", "Test", "WPA2", 80, "5 GHz", 36, 5180, -50));
        check(AdvancedAudit.toCsv(formula).contains("\"'=2+2\""), "CSV formula injection neutralized");
        int[] diff = AdvancedAudit.snapshotDiff(
                AdvancedAudit.parseBssids("AA:AA:AA:00:00:01,DD:DD:DD:00:00:04"), nets);
        check(diff[0] == 2 && diff[1] == 1, "snapshot diff");
        check(AdvancedAudit.wifiQrPayload("Home;5G", "p:a\\ss", "WPA", false)
                .equals("WIFI:T:WPA;S:Home\\;5G;P:p\\:a\\\\ss;;"), "Wi-Fi QR payload escaping");

        check(CapabilityIntel.generation("[802.11AX][WPA3-SAE-CCMP]", 5955).equals("Wi-Fi 6E"),
                "Wi-Fi 6E generation");
        check(CapabilityIntel.pmf("[WPA3-SAE-CCMP][MFPR]").equals("Required"), "PMF required");
        check(CapabilityIntel.ciphers("[WPA2-PSK-CCMP]").contains("CCMP/AES"), "cipher parsing");
        check(CapabilityIntel.akms("[WPA3-SAE-CCMP]").contains("SAE"), "AKM parsing");
        check(CapabilityIntel.interferenceScore(3, 2, 40, 24) > 80, "interference index");

        java.util.List<SurveyStore.Sample> samples = java.util.Arrays.asList(
                new SurveyStore.Sample(1, "Living room", "Home", "AA:AA:AA:00:00:01", -50, 5180, 36, 96),
                new SurveyStore.Sample(2, "Living room", "Home", "AA:AA:AA:00:00:01", -60, 5180, 36, 96),
                new SurveyStore.Sample(3, "Office", "Home", "AA:AA:AA:00:00:01", -78, 2437, 6, 82));
        check(SurveyStore.parse(SurveyStore.encodeAll(samples)).size() == 3, "survey round trip");
        check(SurveyStore.byLocation(samples).get("Living room")[0] == 2, "survey aggregation");
        check(SurveyStore.csv(samples).contains("\"Living room\""), "survey CSV");

        check(AuditEngine.analyze("[RSN-SAE-CCMP][ESS]").security.equals("WPA3"),
                "RSN-SAE is WPA3-only, not transition");
        check(!AuditEngine.analyze("[RSN-SAE-CCMP][ESS]").transition,
                "RSN-SAE has no transition flag");
        check(AuditEngine.analyze("[RSN-PSK-CCMP][RSN-SAE-CCMP][ESS]").security.equals("WPA2/WPA3"),
                "RSN PSK+SAE transition");
        check(AuditEngine.analyze("[WPA2-PSK-CCMP][WPA3-SAE-CCMP][ESS]").transition,
                "explicit WPA2/WPA3 transition");
        check(AuditEngine.analyze("[RSN-OWE-CCMP][ESS]").security.equals("OWE"),
                "RSN-OWE is OWE, not WPA2");
        check(AuditEngine.analyze("[RSN-EAP-CCMP][ESS]").security.equals("WPA2-Enterprise"),
                "RSN-EAP enterprise");
        check(AuditEngine.analyze("[RSN-CCMP][ESS]").security.equals("RSN"),
                "generic RSN stays unclassified");
        check(AuditEngine.channelFromFrequency(5955) == 1, "6 GHz channel 1");
        check(AuditEngine.channelFromFrequency(7115) == 233, "6 GHz channel 233");
        check(AuditEngine.channelFromFrequency(5900) == -1, "5900 MHz is not a Wi-Fi channel");
        check(AuditEngine.band(5924).equals("5 GHz"), "below 5925 is not 6 GHz band");
        check(AuditEngine.band(5955).equals("6 GHz"), "5955 is 6 GHz band");
        check(AdvancedAudit.csvCell(" =2+2").contains("\"' =2+2\""), "CSV leading-space formula neutralized");
        check(AdvancedAudit.csvCell("Home\u0000Net").equals("\"HomeNet\""), "CSV control chars stripped");
        check(AdvancedAudit.toJson(java.util.Collections.singletonList(
                new AdvancedAudit.NetworkInfo("A\u2028B", "AA", "V", "WPA3", 96, "6 GHz", 1, 5955, -40)),
                "2026-12-17").contains("A\\u2028B"), "JSON line separator escaped");

        java.util.List<AdvancedAudit.NetworkInfo> findingNets = java.util.Arrays.asList(
                new AdvancedAudit.NetworkInfo("OpenNet", "AA:AA:AA:00:00:01", "Test", "Open", 5, "2.4 GHz", 6, 2437, -45),
                new AdvancedAudit.NetworkInfo("OldNet", "BB:BB:BB:00:00:02", "Test", "WPA2", 60, "2.4 GHz", 1, 2412, -55),
                new AdvancedAudit.NetworkInfo("NewNet", "CC:CC:CC:00:00:03", "Test", "WPA3", 96, "6 GHz", 1, 5955, -50));
        java.util.List<FindingEngine.Finding> findings = FindingEngine.analyze(findingNets,
                java.util.Arrays.asList("[ESS]", "[WPA2-PSK-TKIP][WPS][ESS]", "[RSN-SAE-CCMP][ESS]"));
        int[] sev = FindingEngine.severityCounts(findings);
        check(sev[0] >= 1, "critical finding for open network");
        check(sev[1] >= 2, "high findings for WPS/TKIP");
        check(findings.get(0).severity == FindingEngine.Severity.CRITICAL, "findings sorted by severity");
        boolean hasCve = false;
        for (FindingEngine.Finding f : findings) if (f.cveReference.contains("CVE-")) hasCve = true;
        check(hasCve, "CVE class reference present");
        check(FindingEngine.decodeCounts(FindingEngine.encodeCounts(sev))[0] == sev[0],
                "baseline counts round trip");
        String profReport = FindingEngine.reportSection(findings, false, "2026-12-17 scan", new int[]{2, 3, 1, 0});
        check(profReport.contains("Professional findings") && profReport.contains("Evidence:")
                && profReport.contains("Before/after"), "professional report section");


        // NetworkRecon: authorized private-subnet limits and risk logic
        check(NetworkRecon.parseIp("192.168.1.1") > 0, "parse private ip");
        check(NetworkRecon.parseIp("999.1.1.1") == -1, "reject invalid ip");
        check(NetworkRecon.isPrivate(NetworkRecon.parseIp("10.0.0.5")), "10/8 private");
        check(NetworkRecon.isPrivate(NetworkRecon.parseIp("172.16.0.5")), "172.16/12 private");
        check(!NetworkRecon.isPrivate(NetworkRecon.parseIp("172.32.0.5")), "172.32 public");
        check(!NetworkRecon.isPrivate(NetworkRecon.parseIp("8.8.8.8")), "public refused");
        check(NetworkRecon.hostsInSubnet(NetworkRecon.parseIp("192.168.1.10"),
                NetworkRecon.parseIp("255.255.255.0")).size() == 254, "/24 has 254 hosts");
        check(NetworkRecon.hostsInSubnet(NetworkRecon.parseIp("8.8.8.8"),
                NetworkRecon.parseIp("255.255.255.0")).isEmpty(), "public subnet refused");
        check(NetworkRecon.hostsInSubnet(NetworkRecon.parseIp("10.0.0.10"),
                NetworkRecon.parseIp("255.0.0.0")).isEmpty(), "oversized subnet refused");
        check(NetworkRecon.hostsInSubnet(NetworkRecon.parseIp("192.168.1.10"),
                NetworkRecon.parseIp("255.255.0.255")).isEmpty(), "non-contiguous mask refused");
        check(NetworkRecon.serviceName(23).equals("Telnet"), "telnet identified");
        check(NetworkRecon.riskFor(23, false) == FindingEngine.Severity.HIGH, "telnet high risk");
        check(NetworkRecon.riskFor(443, false) == null, "https informational");
        check(NetworkRecon.riskFor(80, true) == FindingEngine.Severity.MEDIUM, "gateway http medium");
        check(NetworkRecon.parseArp("IP address HW type Flags HW address Mask Device\n"
                + "192.168.1.1 0x1 0x2 aa:bb:cc:dd:ee:ff * wlan0\n"
                + "192.168.1.2 0x1 0x0 00:00:00:00:00:00 * wlan0\n")
                .get("192.168.1.1").equals("AA:BB:CC:DD:EE:FF"), "arp parse");
        check(NetworkRecon.parseSsdpServer("HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 Router\r\n\r\n")
                .equals("Linux UPnP/1.0 Router"), "ssdp server parse");
        NetworkRecon.Result recon = new NetworkRecon.Result();
        recon.subnet = "192.168.1.0/24";
        recon.scannedAddresses = 254;
        String reconReport = NetworkRecon.reportSection(recon, false, true);
        check(reconReport.contains("[subnet hidden]"), "recon report redacts subnet");


        // v3.3.0: banners, profiles, device diff, router checks
        check(NetworkRecon.sanitizeBanner("SSH-2.0-OpenSSH\r\nBad\u0001").equals("SSH-2.0-OpenSSH"),
                "banner sanitized");
        check(NetworkRecon.bannerConfirms(22, "SSH-2.0-OpenSSH_9.6"), "ssh banner confirms");
        check(!NetworkRecon.bannerConfirms(22, "220 hello"), "wrong banner does not confirm");
        check(NetworkRecon.bannerConfirms(110, "+OK POP3 ready"), "pop3 banner confirms");
        check(NetworkRecon.portsForProfile(0).length == 11, "quick profile ports");
        check(NetworkRecon.portsForProfile(2).length > NetworkRecon.portsForProfile(1).length,
                "extended profile larger");
        check(NetworkRecon.serviceName(7547).contains("TR-069"), "tr069 identified");
        check(NetworkRecon.riskFor(2375, false) == FindingEngine.Severity.HIGH, "docker api high");
        java.util.Set<String> prevKeys = new java.util.HashSet<>(
                java.util.Arrays.asList("ip:192.168.1.1", "ip:192.168.1.5"));
        NetworkRecon.Result recon2 = new NetworkRecon.Result();
        java.util.List<java.util.List<String>> deviceDiffResult =
                NetworkRecon.deviceDiff(prevKeys, recon2.hosts);
        check(deviceDiffResult.get(1).size() == 2, "missing devices detected");
        byte[] dnsQuery = AuditChecks.buildDnsQuery(0x1234, "example.com");
        check(dnsQuery.length == 29 && (dnsQuery[0] & 0xff) == 0x12, "dns query built");
        byte[] dnsResp = new byte[64];
        dnsResp[0] = 0x12; dnsResp[1] = 0x34;
        dnsResp[2] = (byte) 0x81; dnsResp[3] = (byte) 0x80;
        dnsResp[5] = 1; dnsResp[7] = 1;
        int pos = 12;
        dnsResp[pos++] = 7;
        for (char ch : "example".toCharArray()) dnsResp[pos++] = (byte) ch;
        dnsResp[pos++] = 3;
        for (char ch : "com".toCharArray()) dnsResp[pos++] = (byte) ch;
        dnsResp[pos++] = 0;
        dnsResp[pos++] = 0; dnsResp[pos++] = 1; dnsResp[pos++] = 0; dnsResp[pos++] = 1;
        dnsResp[pos++] = (byte) 0xc0; dnsResp[pos++] = 0x0c;
        dnsResp[pos++] = 0; dnsResp[pos++] = 1; dnsResp[pos++] = 0; dnsResp[pos++] = 1;
        dnsResp[pos++] = 0; dnsResp[pos++] = 0; dnsResp[pos++] = 0x0e; dnsResp[pos++] = 0x10;
        dnsResp[pos++] = 0; dnsResp[pos++] = 4;
        dnsResp[pos++] = (byte) 93; dnsResp[pos++] = (byte) 184;
        dnsResp[pos++] = (byte) 216; dnsResp[pos++] = 34;
        AuditChecks.DnsResult parsedDns = AuditChecks.parseDnsResponse(dnsResp, pos);
        check(parsedDns.answered && parsedDns.rcode == 0
                && parsedDns.addresses.contains("93.184.216.34"), "dns response parsed");
        check(!AuditChecks.parseDnsResponse(new byte[4], 4).answered, "short dns rejected");
        java.util.Map<String, String> hdrs = AuditChecks.parseHttpHeaders(
                "HTTP/1.0 200 OK\r\nServer: RouterOS\r\nX-Content-Type-Options: nosniff\r\n\r\n");
        check("RouterOS".equals(hdrs.get("server")), "http server header parsed");
        check(AuditChecks.missingSecurityHeaders(hdrs).size() == 2, "missing headers counted");
        check(AuditChecks.weakTlsProtocol("TLSv1.0"), "tls1.0 weak");
        check(!AuditChecks.weakTlsProtocol("TLSv1.3"), "tls1.3 ok");
        FindingEngine.Finding confFinding = new FindingEngine.Finding(
                FindingEngine.Severity.LOW, "أ", "A", "ev", "ر", "R", "ref")
                .withConfidenceImpact("عالية", "High", "أثر", "Impact");
        check(confFinding.confidence(false).equals("High")
                && confFinding.impact(true).equals("أثر"), "confidence and impact stored");


        check(FindingEngine.postureScore(new int[]{0, 0, 0, 0}) == 100, "posture clean 100");
        check(FindingEngine.postureScore(new int[]{1, 1, 1, 1}) == 57, "posture weights");
        check(FindingEngine.postureScore(new int[]{9, 9, 9, 9}) == 0, "posture floor 0");
        check(FindingEngine.postureGrade(95).equals("A")
                && FindingEngine.postureGrade(57).equals("C")
                && FindingEngine.postureGrade(10).equals("F"), "posture grades");
        String reconJson = NetworkRecon.toJson(recon,
                java.util.Collections.<FindingEngine.Finding>emptyList(),
                "2026-12-17T21:40:00", true);
        check(reconJson.contains("\"subnet\": \"[hidden]\"")
                && reconJson.contains("\"hosts\"")
                && reconJson.contains("\"findings\""), "recon json redacted export");


        check(NetworkRecon.classifyIpv6("fe80::1%wlan0").equals("LINK_LOCAL"), "ipv6 link local");
        check(NetworkRecon.classifyIpv6("fd12:3456::1").equals("ULA"), "ipv6 ula");
        check(NetworkRecon.classifyIpv6("2001:db8::1").equals("GLOBAL"), "ipv6 global");
        check(NetworkRecon.classifyIpv6("::1").equals("LOOPBACK"), "ipv6 loopback");
        check(NetworkRecon.classifyIpv6("192.168.1.1").equals("INVALID"), "ipv4 not ipv6");
        check(NetworkRecon.hasGlobalIpv6(java.util.Arrays.asList("fe80::1", "2606:4700::1")),
                "global ipv6 detected");
        check(!NetworkRecon.hasGlobalIpv6(java.util.Collections.singletonList("fe80::1")),
                "no global ipv6");


        // KnowledgeBase: KEV truth, search, NIST checks, registry
        check(KnowledgeBase.isKev("CVE-2017-0144"), "eternalblue in KEV");
        check(KnowledgeBase.isKev("CVE-2019-0708"), "bluekeep in KEV");
        check(!KnowledgeBase.isKev("CVE-2020-12695"), "callstranger not in KEV");
        check(!KnowledgeBase.isKev("CVE-2017-13077"), "krack not in KEV");
        check(KnowledgeBase.kevEntry("CVE-2017-0144").ransomware.equals("Known"),
                "kev ransomware fact");
        check(KnowledgeBase.SOURCES.length == 8, "eight authoritative sources");
        check(!KnowledgeBase.search("WPS").isEmpty(), "knowledge search WPS");
        check(!KnowledgeBase.search("T1046").isEmpty(), "knowledge search MITRE");
        check(!KnowledgeBase.search("CVE-2019-0708").isEmpty(), "knowledge search KEV cve");
        check(KnowledgeBase.search("zzz-no-such-term").isEmpty(), "knowledge search empty");
        KnowledgeBase.CheckContext ctx = new KnowledgeBase.CheckContext();
        ctx.scanRun = true; ctx.connectedSecurity = "WPA3"; ctx.wpsAdvertised = true;
        ctx.reconRun = true; ctx.upnpAnswered = true; ctx.httpAdminOpen = true;
        java.util.List<KnowledgeBase.CheckResult> nist = KnowledgeBase.nistChecks(ctx);
        check(nist.size() == 6, "six NIST checks");
        check(nist.get(0).status.equals("PASS"), "NIST crypto pass");
        check(nist.get(1).status.equals("FAIL"), "NIST WPS fail");
        check(nist.get(3).status.equals("FAIL"), "NIST UPnP fail");
        KnowledgeBase.CheckContext emptyCtx = new KnowledgeBase.CheckContext();
        check(KnowledgeBase.nistChecks(emptyCtx).get(0).status.equals("UNKNOWN"),
                "NIST unknown without evidence");
        FindingEngine.Finding kevFinding = new FindingEngine.Finding(
                FindingEngine.Severity.MEDIUM, "أ", "SMB", "ev", "ر", "R",
                "CVE-2017-0144 (EternalBlue class)");
        KnowledgeBase.annotate(java.util.Collections.singletonList(kevFinding));
        check(kevFinding.kevKnownExploited, "KEV annotation applied");


        // ThreatIntel active tools
        FindingEngine.Finding telnetFinding = new FindingEngine.Finding(
                FindingEngine.Severity.HIGH, "أ", "Telnet open (cleartext)", "192.168.1.1:23",
                "ر", "Disable", "No single CVE");
        FindingEngine.Finding smbFinding = new FindingEngine.Finding(
                FindingEngine.Severity.MEDIUM, "أ", "SMB/NetBIOS file sharing open", "192.168.1.5:445",
                "ر", "Disable SMBv1", "CVE-2017-0144 (EternalBlue class)");
        KnowledgeBase.annotate(java.util.Arrays.asList(telnetFinding, smbFinding));
        java.util.List<ThreatIntel.Exposure> exposures = ThreatIntel.mitreExposure(
                java.util.Arrays.asList(telnetFinding, smbFinding), null);
        boolean hasT1040 = false, hasT1021 = false, hasT1190 = false;
        for (ThreatIntel.Exposure e : exposures) {
            if (e.techniqueId.equals("T1040")) hasT1040 = true;
            if (e.techniqueId.equals("T1021")) hasT1021 = true;
            if (e.techniqueId.equals("T1190")) hasT1190 = true;
        }
        check(hasT1040 && hasT1021 && hasT1190, "MITRE exposure mapping");
        check(ThreatIntel.mitreExposure(
                java.util.Collections.<FindingEngine.Finding>emptyList(), null).isEmpty(),
                "MITRE no evidence no exposure");
        ThreatIntel.AppFacts appFacts = new ThreatIntel.AppFacts();
        appFacts.permissionCount = 6; appFacts.hasInternetPermission = true;
        java.util.List<ThreatIntel.SelfCheck> owasp = ThreatIntel.owaspSelfCheck(appFacts);
        check(owasp.size() == 5 && owasp.get(0).status.equals("PASS"), "OWASP self-check pass");
        appFacts.backupAllowed = true;
        check(ThreatIntel.owaspSelfCheck(appFacts).get(0).status.equals("FAIL"),
                "OWASP backup fail detected");
        ThreatIntel.DeviceFacts deviceFacts = new ThreatIntel.DeviceFacts();
        deviceFacts.wifiEnabled = true; deviceFacts.sdkInt = 34;
        java.util.List<ThreatIntel.SelfCheck> androidChecks =
                ThreatIntel.androidCapabilityCheck(deviceFacts);
        check(androidChecks.get(0).status.equals("PASS")
                && androidChecks.get(1).status.equals("FAIL"),
                "Android capability validation");


        // Allowlist, audit log, CVSS
        java.util.Set<String> allow = NetworkRecon.parseAllowlist(
                "192.168.1.1, 8.8.8.8 10.0.0.5; garbage 999.1.1.1");
        check(allow.size() == 2 && allow.contains("192.168.1.1")
                && !allow.contains("8.8.8.8"), "allowlist private only");
        check(NetworkRecon.parseAllowlist("").isEmpty(), "allowlist empty");
        check(NetworkRecon.auditLine("2026-12-17 22:00:00", "recon-start", "LAN")
                .contains("recon-start"), "audit line format");
        check(KnowledgeBase.kevEntry("CVE-2021-44228").cvssScore == 10.0,
                "log4shell CVSS 10");
        check(KnowledgeBase.kevEntry("CVE-2017-0144").cvssScore == 8.8,
                "eternalblue CVSS 8.8");
        boolean allCvss = true;
        for (KnowledgeBase.KevEntry kev : KnowledgeBase.KEV) {
            if (kev.cvssScore <= 0 || kev.cvssSeverity.isEmpty()) allCvss = false;
        }
        check(allCvss, "every KEV entry has CVSS");


        // AdminTools
        byte[] mac = AdminTools.parseMac("AA:BB:CC:DD:EE:FF");
        check(mac != null && mac.length == 6 && (mac[0] & 0xFF) == 0xAA, "MAC parse");
        check(AdminTools.parseMac("not-a-mac") == null, "MAC invalid rejected");
        byte[] packet = AdminTools.magicPacket(mac);
        check(packet != null && packet.length == 102
                && packet[0] == (byte) 0xFF && packet[6] == mac[0]
                && packet[96] == mac[0], "WoL magic packet");
        check(AdminTools.isPrivateTarget("192.168.1.1")
                && !AdminTools.isPrivateTarget("8.8.8.8"), "private target gate");
        check(AdminTools.parsePortList("80,443,8000-8002").size() == 5, "port list ranges");
        check(AdminTools.parsePortList("99999,abc").isEmpty(), "port list invalid");
        Double pingMs = AdminTools.parsePingTimeMs(
                "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=2.34 ms");
        check(pingMs != null && Math.abs(pingMs - 2.34) < 0.001, "ping time parse");
        AdminTools.PingResult pr = new AdminTools.PingResult();
        pr.sent = 4; pr.timesMs.addAll(java.util.Arrays.asList(10.0, 12.0, 11.0));
        check(pr.lossPercent() == 25 && pr.jitterMs() > 0, "ping stats");
        check(AdminTools.isValidHostname("example.com")
                && !AdminTools.isValidHostname("bad host!"), "hostname validation");
        check(AdminTools.ping("8.8.8.8", 1).error.equals("private-target-only"),
                "ping public refused");

        // Named professional screens (Master Order 4.0)
        check(ScreenDirectory.SCREENS.size() == 14, "14 named screens");
        java.util.Set<String> screenIds = new java.util.HashSet<>();
        boolean screensValid = true;
        for (ScreenDirectory.Screen sc : ScreenDirectory.SCREENS) {
            if (!screenIds.add(sc.id) || sc.tab < 0 || sc.tab > UiModel.TAB_MORE
                    || sc.anchor.isEmpty() || sc.english.isEmpty() || sc.arabic.isEmpty())
                screensValid = false;
        }
        check(screensValid, "screen ids unique, tabs/anchors valid");
        check(ScreenDirectory.byId("dashboard") != null
                && ScreenDirectory.byId("tls-analyzer").tab == UiModel.TAB_DEVICES
                && ScreenDirectory.byId("settings").tab == UiModel.TAB_MORE
                && ScreenDirectory.byId("nope") == null, "screen lookup");
        check(ScreenDirectory.byId("authorized-testing").title(true).length() > 0
                && ScreenDirectory.byId("authorized-testing").title(false)
                        .equals("Authorized Testing"), "screen bilingual titles");

        // Pentest workflow + attack-surface ranking (v4.1.0)
        PentestWorkflow.Engagement eng = new PentestWorkflow.Engagement();
        check(!PentestWorkflow.advance(eng) && eng.phase == PentestWorkflow.Phase.SCOPE,
                "workflow blocked without scope");
        eng.scopeDefined = true; eng.scopeNote = "home LAN";
        check(PentestWorkflow.advance(eng)
                && eng.phase == PentestWorkflow.Phase.AUTHORIZATION, "scope gate advances");
        check(!PentestWorkflow.advance(eng), "authorization gate blocks active phases");
        eng.authorized = true; eng.reconDone = true; eng.enumerationDone = true;
        eng.assessmentDone = true; eng.validationDone = true; eng.riskDone = true;
        eng.remediationDone = true; eng.retestDone = true;
        int steps = 0;
        while (PentestWorkflow.advance(eng) && steps < 20) steps++;
        check(eng.phase == PentestWorkflow.Phase.REPORT
                && PentestWorkflow.progressPercent(eng) == 100, "workflow reaches report");
        PentestWorkflow.Engagement tampered = PentestWorkflow.Engagement.decode("RECON|0|0|1|0|0|0|0|0|0|");
        check(!PentestWorkflow.advance(tampered)
                && tampered.phase == PentestWorkflow.Phase.SCOPE, "tampered active state reset to scope");
        PentestWorkflow.Engagement round = PentestWorkflow.Engagement.decode(eng.encode());
        check(round.phase == eng.phase && round.authorized && round.scopeNote.equals("home LAN"),
                "engagement encode/decode round-trip");
        java.util.List<AdvancedAudit.NetworkInfo> rankNets = java.util.Arrays.asList(
                new AdvancedAudit.NetworkInfo("OpenNet", "AA:AA:AA:00:00:11", "X", "Open", 5, "2.4 GHz", 6, 2437, -40),
                new AdvancedAudit.NetworkInfo("SafeNet", "BB:BB:BB:00:00:12", "Y", "WPA3", 96, "5 GHz", 36, 5180, -45));
        java.util.List<FindingEngine.Finding> rankFindings = FindingEngine.analyze(rankNets,
                java.util.Arrays.asList("[ESS]", "[WPA3-SAE-CCMP][ESS]"));
        java.util.List<PentestWorkflow.Ranked> ranked = PentestWorkflow.rankAttackSurface(rankFindings);
        check(!ranked.isEmpty() && ranked.get(0).score >= ranked.get(ranked.size() - 1).score
                && ranked.get(0).finding.severity == FindingEngine.Severity.CRITICAL,
                "attack surface ranked critical first");
        check(ranked.get(0).confirmation == PentestWorkflow.Confirmation.CONFIRMED_CONFIG,
                "observed open network is confirmed configuration");
        check(PentestWorkflow.safeValidationPlan(ranked.get(0).finding, false)
                .contains("isolated authorized lab"), "safe validation lab-only PoC");
        check(PentestWorkflow.reportSection(eng, ranked, false)
                .contains("not a device proven exploitable"), "workflow report honesty note");
        check(PentestWorkflow.rankAttackSurface(null).isEmpty(), "ranking null-safe");


        // Wireless protocol intelligence (v4.2.0)
        java.util.List<WirelessIntel.Bss> wl = java.util.Arrays.asList(
                new WirelessIntel.Bss("Home", "AA:BB:CC:00:00:01", "[WPA2-PSK-CCMP][WPA3-SAE-CCMP][MFPC][ESS]", 5180, -50, 80),
                new WirelessIntel.Bss("Home", "11:22:33:00:00:02", "[ESS]", 2437, -30, 20),
                new WirelessIntel.Bss("Cafe", "DD:EE:FF:00:00:03", "[WPA3-SAE-CCMP][MFPR][ESS]", 5955, -60, 20),
                new WirelessIntel.Bss("Busy", "DD:EE:FF:00:00:04", "[WPA2-PSK-CCMP][ESS]", 5180, -40, 20));
        WirelessIntel.Summary ws = WirelessIntel.summarize(wl);
        check(ws.total == 4 && ws.band24 == 1 && ws.band5 == 2 && ws.band6 == 1, "wireless band summary");
        check(ws.transition == 1 && ws.wpa3Only == 1, "transition vs WPA3-only counted");
        check(ws.pmfRequired == 1 && ws.pmfCapable == 1, "PMF states counted");
        java.util.List<WirelessIntel.RogueSignal> rogue = WirelessIntel.rogueSignals(wl);
        check(rogue.size() == 1 && rogue.get(0).suspicious() && rogue.get(0).signals.size() >= 3,
                "multi-signal rogue suspicion (open clone + spread + OUI + stronger twin)");
        java.util.List<WirelessIntel.Bss> legit = java.util.Arrays.asList(
                new WirelessIntel.Bss("Mesh", "AA:BB:CC:00:00:01", "[WPA3-SAE-CCMP][ESS]", 5180, -50, 80),
                new WirelessIntel.Bss("Mesh", "AA:BB:CC:00:00:02", "[WPA3-SAE-CCMP][ESS]", 2437, -55, 20));
        check(WirelessIntel.rogueSignals(legit).isEmpty(), "legit same-vendor mesh not flagged");
        String wbase = WirelessIntel.encodeBaseline(legit);
        java.util.List<WirelessIntel.Bss> downgraded = java.util.Arrays.asList(
                new WirelessIntel.Bss("Mesh", "AA:BB:CC:00:00:01", "[WPA2-PSK-CCMP][ESS]", 5220, -50, 80),
                new WirelessIntel.Bss("Mesh", "AA:BB:CC:00:00:02", "[WPA3-SAE-CCMP][ESS]", 2437, -55, 20));
        java.util.List<WirelessIntel.Change> changes = WirelessIntel.configChanges(wbase, downgraded);
        check(changes.size() == 2 && changes.get(0).downgrade, "config change + downgrade detected");
        check(WirelessIntel.configChanges(wbase, legit).isEmpty(), "no change vs identical baseline");
        check(WirelessIntel.bestChannel5(wl) != 36, "5 GHz recommendation avoids busy ch36");
        check(WirelessIntel.bestChannel5(legit.subList(1, 2)) == -1, "no 5 GHz AP -> no recommendation");
        check(WirelessIntel.reportSection(wl, changes, false).contains("not proof"),
                "wireless report honesty label");
        check(WirelessIntel.summarize(null).total == 0
                && WirelessIntel.rogueSignals(null).isEmpty(), "wireless null-safe");


        // Active-testing depth (v4.3.0): exposure, segmentation, DNS indicators
        java.util.List<ActiveTestingIntel.HostExposure> ah = java.util.Arrays.asList(
                new ActiveTestingIntel.HostExposure("192.168.1.1", true, false,
                        java.util.Arrays.asList(80, 443, 53)),
                new ActiveTestingIntel.HostExposure("192.168.1.10", false, false,
                        java.util.Arrays.asList(445, 3306)),
                new ActiveTestingIntel.HostExposure("192.168.1.20", false, false,
                        java.util.Arrays.asList(554, 1883)),
                new ActiveTestingIntel.HostExposure("192.168.1.30", false, true,
                        java.util.Arrays.asList(22)));
        java.util.List<ActiveTestingIntel.Exposure> rankedExp =
                ActiveTestingIntel.rankExposure(ah);
        check(rankedExp.size() == 3, "exposure ranking excludes self");
        check(rankedExp.get(0).ip.equals("192.168.1.10")
                && rankedExp.get(0).score == 40, "SMB+MySQL exposure score 40");
        check(ActiveTestingIntel.exposureOf(ah.get(0)).cleartextManagement,
                "gateway HTTP admin is cleartext management");
        check(ActiveTestingIntel.categoryOf(23) == ActiveTestingIntel.Category.MANAGEMENT
                && ActiveTestingIntel.categoryOf(27017) == ActiveTestingIntel.Category.DATABASE
                && ActiveTestingIntel.categoryOf(554) == ActiveTestingIntel.Category.IOT_MEDIA,
                "port categories");
        check(ActiveTestingIntel.exposureOf(new ActiveTestingIntel.HostExposure(
                "192.168.1.99", false, false, java.util.Collections.emptyList())).level
                .equals("NONE"), "no open ports -> NONE exposure");
        ActiveTestingIntel.Segmentation seg = ActiveTestingIntel.assessSegmentation(ah);
        check(seg.flatNetwork && seg.subnet24Count == 1, "flat network detected");
        check(seg.sensitiveWithIot, "sensitive host shares subnet with IoT");
        check(seg.gatewayCleartextAdmin, "gateway cleartext admin flagged");
        java.util.List<ActiveTestingIntel.HostExposure> segmented = java.util.Arrays.asList(
                new ActiveTestingIntel.HostExposure("192.168.1.10", false, false,
                        java.util.Arrays.asList(445)),
                new ActiveTestingIntel.HostExposure("192.168.2.20", false, false,
                        java.util.Arrays.asList(554)));
        ActiveTestingIntel.Segmentation seg2 =
                ActiveTestingIntel.assessSegmentation(segmented);
        check(!seg2.flatNetwork && !seg2.sensitiveWithIot && seg2.subnet24Count == 2,
                "separate subnets not flagged flat/sensitive-with-IoT");
        ActiveTestingIntel.DnsAssessment dnsOk = ActiveTestingIntel.assessDns(
                java.util.Arrays.asList(
                        new ActiveTestingIntel.DnsObservation("192.168.1.1", "example.com",
                                true, 0, true, java.util.Arrays.asList("93.184.216.34"), false),
                        new ActiveTestingIntel.DnsObservation("192.168.1.1",
                                "nonexistent.example.com", true, 3, true,
                                java.util.Collections.emptyList(), true)));
        check(dnsOk.consistent && dnsOk.indicators.contains("nxdomain-correct"),
                "clean DNS consistent + NXDOMAIN correct");
        ActiveTestingIntel.DnsAssessment dnsBad = ActiveTestingIntel.assessDns(
                java.util.Arrays.asList(
                        new ActiveTestingIntel.DnsObservation("192.168.1.1", "example.com",
                                true, 0, true, java.util.Arrays.asList("192.168.1.1"), false),
                        new ActiveTestingIntel.DnsObservation("192.168.1.1",
                                "nonexistent.example.com", true, 0, true,
                                java.util.Arrays.asList("203.0.113.9"), true)));
        check(!dnsBad.consistent
                && dnsBad.indicators.contains("private-answer-for-public-name")
                && dnsBad.indicators.contains("nxdomain-hijack-indicator"),
                "private answer + NXDOMAIN hijack indicators");
        ActiveTestingIntel.DnsAssessment dnsDisagree = ActiveTestingIntel.assessDns(
                java.util.Arrays.asList(
                        new ActiveTestingIntel.DnsObservation("192.168.1.1", "example.com",
                                true, 0, true, java.util.Arrays.asList("93.184.216.34"), false),
                        new ActiveTestingIntel.DnsObservation("192.168.1.2", "example.com",
                                true, 0, true, java.util.Arrays.asList("203.0.113.9"), false)));
        check(dnsDisagree.indicators.contains("resolver-disagreement"),
                "resolver disagreement indicator");
        check(ActiveTestingIntel.reportSection(ah, null, false)
                .contains("does not prove Internet exposure"),
                "active-testing report honesty limits");
        check(ActiveTestingIntel.rankExposure(null).isEmpty()
                && ActiveTestingIntel.assessDns(null).observations == 0
                && ActiveTestingIntel.assessSegmentation(null).hostCount == 0,
                "active-testing null-safe");


        // Device fingerprints + known registry (v4.4.0, parity 17)
        DeviceFingerprint.Evidence cam = new DeviceFingerprint.Evidence("192.168.1.50");
        cam.hostname = "ipcam-front"; cam.vendor = "Hangzhou Hikvision Digital";
        cam.openPorts.add(554);
        DeviceFingerprint.Result camR = DeviceFingerprint.classify(cam);
        check(camR.type == DeviceFingerprint.Type.CAMERA
                && camR.confidence.equals("HIGH") && camR.evidence.size() >= 3,
                "camera fingerprint high confidence with evidence");
        DeviceFingerprint.Evidence gw = new DeviceFingerprint.Evidence("192.168.1.1");
        gw.gateway = true; gw.openPorts.add(53); gw.openPorts.add(80);
        check(DeviceFingerprint.classify(gw).type == DeviceFingerprint.Type.ROUTER,
                "gateway fingerprint router");
        DeviceFingerprint.Evidence prn = new DeviceFingerprint.Evidence("192.168.1.60");
        prn.openPorts.add(9100); prn.services.add("_ipp._tcp");
        check(DeviceFingerprint.classify(prn).type == DeviceFingerprint.Type.PRINTER,
                "printer fingerprint from port+ipp service");
        DeviceFingerprint.Evidence tv = new DeviceFingerprint.Evidence("192.168.1.70");
        tv.hostname = "livingroom-tv"; tv.openPorts.add(8008);
        check(DeviceFingerprint.classify(tv).type == DeviceFingerprint.Type.TV_MEDIA,
                "tv fingerprint hostname+cast port");
        DeviceFingerprint.Evidence bare = new DeviceFingerprint.Evidence("192.168.1.99");
        bare.openPorts.add(80);
        DeviceFingerprint.Result bareR = DeviceFingerprint.classify(bare);
        check(bareR.type == DeviceFingerprint.Type.UNKNOWN
                && bareR.confidence.equals("NONE") && bareR.evidence.isEmpty(),
                "single web port stays unknown, no fake evidence");
        DeviceFingerprint.Evidence win = new DeviceFingerprint.Evidence("192.168.1.80");
        win.hostname = "desktop-nero"; win.ttl = 128; win.openPorts.add(3389);
        DeviceFingerprint.Result winR = DeviceFingerprint.classify(win);
        check(winR.type == DeviceFingerprint.Type.COMPUTER
                && winR.osHint.equals("windows-like"), "computer + windows ttl hint");
        DeviceFingerprint.Evidence iot = new DeviceFingerprint.Evidence("192.168.1.90");
        iot.hostname = "tuya-plug"; iot.openPorts.add(1883);
        check(DeviceFingerprint.classify(iot).type == DeviceFingerprint.Type.SMART_HOME,
                "iot fingerprint hostname+mqtt");
        check(DeviceFingerprint.classify(null).type == DeviceFingerprint.Type.UNKNOWN,
                "fingerprint null-safe");
        DeviceFingerprint.Evidence macDev = new DeviceFingerprint.Evidence("192.168.1.50");
        macDev.mac = "44:19:B6:01:02:03";
        check(DeviceFingerprint.deviceKey(macDev).equals("mac:4419B6010203"),
                "registry key from real mac");
        DeviceFingerprint.Evidence randMac = new DeviceFingerprint.Evidence("192.168.1.51");
        randMac.mac = "02:11:22:33:44:55"; randMac.hostname = "Phone";
        check(DeviceFingerprint.deviceKey(randMac).startsWith("ip:192.168.1.51"),
                "randomized mac falls back to weaker ip key");
        DeviceFingerprint.Merge merge1 = DeviceFingerprint.mergeRegistry(
                java.util.Collections.emptyList(),
                java.util.Arrays.asList(cam, gw), 1000L);
        check(merge1.newKeys.size() == 2 && merge1.registry.size() == 2,
                "first merge: both devices new");
        check(DeviceFingerprint.rename(merge1.registry,
                DeviceFingerprint.deviceKey(cam), "كاميرا|الباب", "note\nline"),
                "rename known device");
        String encoded = DeviceFingerprint.encodeRegistry(merge1.registry);
        java.util.List<DeviceFingerprint.Known> decoded =
                DeviceFingerprint.decodeRegistry(encoded + "\ngarbage-line");
        check(decoded.size() == 2 && decoded.get(0).name.equals("كاميرا|الباب")
                && decoded.get(0).note.equals("note\nline"),
                "registry round trip with escaping, garbage skipped");
        DeviceFingerprint.Merge merge2 = DeviceFingerprint.mergeRegistry(decoded,
                java.util.Arrays.asList(cam, tv), 2000L);
        check(merge2.newKeys.size() == 1 && merge2.registry.size() == 3
                && merge2.registry.get(0).name.equals("كاميرا|الباب")
                && merge2.registry.get(0).firstSeen == 1000L
                && merge2.registry.get(0).lastSeen == 2000L,
                "second merge: one new, name/first-seen preserved");
        check(DeviceFingerprint.reportSection(java.util.Arrays.asList(cam), false)
                .contains("not proof"), "fingerprint report honesty limits");

        // ---- Channel & coverage visuals (v4.5.0, parity 18) ----
        java.util.List<ChannelVisuals.Span> spans = java.util.Arrays.asList(
                new ChannelVisuals.Span("Home", 2412, 20, -45),
                new ChannelVisuals.Span("Neighbor", 2417, 20, -50),
                new ChannelVisuals.Span("Far5", 5180, 80, -60));
        check(ChannelVisuals.spansForBand(spans, "2.4 GHz").size() == 2
                && ChannelVisuals.spansForBand(spans, "6 GHz").isEmpty(),
                "spans grouped by band");
        check(ChannelVisuals.centerMhz("2.4 GHz", 6) == 2437
                && ChannelVisuals.centerMhz("5 GHz", 36) == 5180
                && ChannelVisuals.centerMhz("6 GHz", 5) == 5975,
                "channel center frequencies");
        check(ChannelVisuals.channelLoad(spans, 2412, 20) > 0.7
                && ChannelVisuals.channelLoad(spans, 2462, 20) == 0,
                "overlap load high on busy ch1, zero on empty ch11");
        ChannelVisuals.ChannelAdvice adv24 = ChannelVisuals.adviseBand(spans, "2.4 GHz");
        check(adv24 != null && adv24.bestChannel == 6 && adv24.worstChannel == 1,
                "2.4 advice picks empty channel 6 (11 also empty)");
        check(ChannelVisuals.adviseBand(spans, "6 GHz") == null
                && ChannelVisuals.adviseBand(null, "5 GHz") == null,
                "advice null for empty band, null-safe");
        java.util.List<SurveyStore.Sample> survey = java.util.Arrays.asList(
                new SurveyStore.Sample(1000, "غرفة النوم", "Home", "aa", -82, 2412, 1, 80),
                new SurveyStore.Sample(2000, "غرفة النوم", "Home", "aa", -78, 2412, 1, 80),
                new SurveyStore.Sample(1500, "الصالة", "Home", "aa", -45, 2412, 1, 80));
        java.util.List<ChannelVisuals.Cell> cells = ChannelVisuals.heatmapCells(survey);
        check(cells.size() == 2 && cells.get(0).avgLevel == -80 && cells.get(0).bucket == 3
                && cells.get(1).bucket == 0, "heatmap cells avg + buckets, first-seen order");
        check(ChannelVisuals.gridColumns(1) == 1 && ChannelVisuals.gridColumns(4) == 2
                && ChannelVisuals.gridColumns(9) == 3 && ChannelVisuals.gridColumns(20) == 4,
                "heatmap grid columns");
        ChannelVisuals.Trend trend = ChannelVisuals.signalTrend(survey, "غرفة النوم");
        check(trend != null && trend.points == 2 && trend.deltaDb == 4 && trend.avgLevel == -80,
                "signal trend delta/avg");
        check(ChannelVisuals.signalTrend(survey, "nowhere") == null
                && ChannelVisuals.signalTrend(null, null) == null, "trend null-safe");
        java.util.List<String> advice = ChannelVisuals.placementAdvice(cells, false);
        check(advice.size() >= 2 && advice.get(0).contains("غرفة النوم")
                && advice.toString().contains("not coordinates"),
                "placement advice names weakest place + honesty note");
        check(ChannelVisuals.placementAdvice(java.util.Collections.emptyList(), false)
                .get(0).contains("No site-survey"), "placement advice empty state");
        String cvReport = ChannelVisuals.reportSection(spans, survey, false);
        check(cvReport.contains("least-loaded channel 6")
                && cvReport.contains("not a floor plan")
                && cvReport.contains("not measured airtime"),
                "channel visuals report honesty limits");

        // ---- UI/UX redesign model (v4.6.0, roadmap stage 1) ----
        check(UiModel.verdict(0, 0, 0, 0, -1) == UiModel.Verdict.NO_DATA,
                "ui verdict no data before scan");
        check(UiModel.verdict(10, 90, 0, 0, 95) == UiModel.Verdict.GOOD,
                "ui verdict good when clean");
        check(UiModel.verdict(10, 90, 1, 0, 95) == UiModel.Verdict.ATTENTION,
                "ui verdict attention when risky networks exist");
        check(UiModel.verdict(10, 90, 0, 1, 95) == UiModel.Verdict.RISK,
                "ui verdict risk when suspicious duplicate exists");
        check(UiModel.verdict(10, 90, 0, 0, 30) == UiModel.Verdict.RISK,
                "ui verdict risk when connected network is weak");
        check(UiModel.verdictText(UiModel.Verdict.NO_DATA, true).contains("لسه"),
                "ui verdict plain arabic no-data text");
        check(UiModel.topActions(0, 0, 0, 0, 0, -1, 0, false).size() == 1
                && UiModel.topActions(0, 0, 0, 0, 0, -1, 0, false).get(0).equals("SCAN"),
                "ui top action before scan is scan only");
        java.util.List<String> top = UiModel.topActions(12, 3, 1, 2, 1, 40, -80, true);
        check(top.size() == 3 && top.get(0).equals("VERIFY_AP")
                && top.get(1).equals("FIX_SECURITY") && top.get(2).equals("DISABLE_WPS"),
                "ui top actions capped at 3, priority order");
        java.util.List<String> calm = UiModel.topActions(5, 0, 0, 0, 0, 95, -50, false);
        check(calm.size() == 3 && calm.get(0).equals("CHECK_DEVICES"),
                "ui top actions fill with calm next steps");
        check(UiModel.actionText("CHANGE_CHANNEL", false, 6).contains("6")
                && UiModel.actionText(null, true, 1).length() > 0,
                "ui action text channel + null-safe");
        check(UiModel.tabForNav(0) == UiModel.TAB_HOME
                && UiModel.tabForNav(1) == UiModel.TAB_DEVICES
                && UiModel.tabForNav(2) == UiModel.TAB_ANALYZE
                && UiModel.tabForNav(3) == UiModel.TAB_TOOLS
                && UiModel.tabForNav(4) == UiModel.TAB_MORE
                && UiModel.tabForNav(99) == UiModel.TAB_HOME,
                "ui bottom nav order home/devices/analyze/tools/more");
        check(UiModel.navIndexForTab(UiModel.TAB_SURVEY) == 3
                && UiModel.navIndexForTab(UiModel.TAB_PASSWORD) == 3
                && UiModel.navIndexForTab(UiModel.TAB_HARDEN) == 3
                && UiModel.navIndexForTab(UiModel.TAB_DEVICES) == 1,
                "ui tools sub-tabs highlight tools nav");
        check(!UiModel.detailsVisible(false, false)
                && UiModel.detailsVisible(false, true)
                && UiModel.detailsVisible(true, false),
                "ui progressive disclosure simple vs pro");
        check(UiModel.touchTargetDp(40) == 48 && UiModel.touchTargetDp(64) == 64
                && UiModel.clampTab(99) == UiModel.TAB_MORE && UiModel.clampTab(-1) == 0,
                "ui touch target floor + tab clamp");

        // ---- Network tools completeness (v4.7.0, parity stage 19) ----
        NetworkTools.Subnet s24 = NetworkTools.subnet("192.168.1.10/24");
        check(s24 != null && s24.network.equals("192.168.1.0")
                && s24.broadcast.equals("192.168.1.255")
                && s24.firstHost.equals("192.168.1.1")
                && s24.lastHost.equals("192.168.1.254")
                && s24.hostCount == 254 && s24.totalAddresses == 256
                && s24.netmask.equals("255.255.255.0")
                && s24.wildcard.equals("0.0.0.255"), "subnet /24 fields");
        NetworkTools.Subnet s31 = NetworkTools.subnet("10.0.0.1/31");
        check(s31 != null && s31.hostCount == 2
                && s31.firstHost.equals("10.0.0.0")
                && s31.lastHost.equals("10.0.0.1"), "subnet /31 both hosts usable");
        NetworkTools.Subnet s32 = NetworkTools.subnet("10.0.0.7/32");
        check(s32 != null && s32.hostCount == 1
                && s32.firstHost.equals("10.0.0.7")
                && s32.lastHost.equals("10.0.0.7")
                && s32.network.equals(s32.broadcast), "subnet /32 single host");
        check(NetworkTools.subnet("192.168.1.1/33") == null
                && NetworkTools.subnet("999.1.1.1/24") == null
                && NetworkTools.subnet("192.168.1.1") == null
                && NetworkTools.subnet(null) == null
                && NetworkTools.subnet("192.168.1.1/x") == null,
                "subnet invalid input null");
        check(NetworkTools.ipInfo("192.168.1.1").scope.equals("private")
                && NetworkTools.ipInfo("10.5.0.1").rangeName.contains("10.0.0.0/8")
                && NetworkTools.ipInfo("172.20.0.1").scope.equals("private")
                && NetworkTools.ipInfo("172.32.0.1").scope.equals("public"),
                "ip info RFC1918 boundaries");
        check(NetworkTools.ipInfo("127.0.0.1").scope.equals("loopback")
                && NetworkTools.ipInfo("169.254.3.4").scope.equals("link-local"),
                "ip info loopback + link-local");
        check(NetworkTools.ipInfo("100.100.0.1").scope.equals("cgnat")
                && NetworkTools.ipInfo("100.128.0.1").scope.equals("public"),
                "ip info CGNAT /10 boundaries");
        check(NetworkTools.ipInfo("224.0.0.251").scope.equals("multicast")
                && NetworkTools.ipInfo("192.0.2.9").scope.equals("reserved")
                && NetworkTools.ipInfo("255.255.255.255").rangeName.contains("broadcast"),
                "ip info multicast + reserved ranges");
        check(NetworkTools.ipInfo("8.8.8.8").scope.equals("public")
                && NetworkTools.ipInfo("8.8.8.8").rangeName.contains("not a whois")
                && NetworkTools.ipInfo("not-an-ip") == null
                && NetworkTools.ipInfo(null) == null,
                "ip info public honest offline note + invalid null");
        java.util.List<Integer> quick = NetworkTools.portProfile("quick");
        java.util.List<Integer> sortedQuick = new java.util.ArrayList<>(quick);
        java.util.Collections.sort(sortedQuick);
        check(quick.equals(sortedQuick) && quick.contains(80) && quick.contains(443)
                && new java.util.HashSet<>(quick).size() == quick.size(),
                "port profile quick sorted deduped");
        check(NetworkTools.portProfile("extended")
                        .containsAll(NetworkTools.portProfile("common"))
                && NetworkTools.portProfile("common").containsAll(quick)
                && NetworkTools.portProfile("nope").isEmpty()
                && NetworkTools.portProfileCsv("quick").startsWith("22,53,80"),
                "port profiles nested, unknown empty, csv");
        java.util.List<NetworkTools.LatencySample> latencyDecoded = NetworkTools.decodeLatency(
                "1000:12.50\ngarbage\n2000:20.00\n3000:-5\n:9\n4000:15.00");
        check(latencyDecoded.size() == 3 && latencyDecoded.get(0).ms == 12.5
                && NetworkTools.encodeLatency(latencyDecoded)
                        .equals("1000:12.50\n2000:20.00\n4000:15.00"),
                "latency encode/decode round-trip, malformed skipped");
        String trimmed = "";
        for (int i = 0; i < 5; i++) {
            trimmed = NetworkTools.appendLatency(trimmed, 1000L * (i + 1), 10 + i, 3);
        }
        java.util.List<NetworkTools.LatencySample> kept = NetworkTools.decodeLatency(trimmed);
        check(kept.size() == 3 && kept.get(0).timestampMs == 3000
                && kept.get(2).ms == 14, "latency history trimmed to cap");
        NetworkTools.LatencyStats stats = NetworkTools.latencyStats(latencyDecoded);
        check(stats.count == 3 && Math.abs(stats.avgMs - 15.833) < 0.01
                && stats.minMs == 12.5 && stats.maxMs == 20.0
                && Math.abs(stats.jitterMs - 6.25) < 0.01
                && NetworkTools.latencyStats(java.util.Collections.emptyList()).count == 0,
                "latency stats avg/min/max/jitter + empty");
        NetworkTools.Hop ttlHop = NetworkTools.parseHopLine(
                "From 192.168.1.1 icmp_seq=1 Time to live exceeded");
        check(ttlHop != null && ttlHop.ip.equals("192.168.1.1")
                && ttlHop.ttlExceeded && !ttlHop.reply && ttlHop.ms == null,
                "hop parser TTL-exceeded line");
        NetworkTools.Hop replyHop = NetworkTools.parseHopLine(
                "64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.23 ms");
        check(replyHop != null && replyHop.reply && !replyHop.ttlExceeded
                && Math.abs(replyHop.ms - 1.23) < 0.001, "hop parser echo reply line");
        check(NetworkTools.parseHopLine(null) == null
                && NetworkTools.parseHopLine("") == null
                && NetworkTools.parseHopLine(
                        "PING 192.168.1.1 (192.168.1.1) 56(84) bytes of data.") == null
                && NetworkTools.parseHopLine("1 packets transmitted, 0 received") == null,
                "hop parser null/header/stats safe");
        AdminTools.TraceResult refused = AdminTools.traceroute("8.8.8.8", 15);
        check(refused.error.equals("private-target-only") && refused.hops.isEmpty()
                && !refused.reached, "traceroute refuses public target");


        // Data & trust (v4.8.0)
        check(DataTrust.classify("scan_history").equals(DataTrust.HISTORY)
                && DataTrust.classify("latency_history").equals(DataTrust.HISTORY), "trust history keys");
        check(DataTrust.classify("device_registry").equals(DataTrust.DEVICES)
                && DataTrust.classify("recon_allowlist").equals(DataTrust.DEVICES), "trust device keys");
        check(DataTrust.classify("survey_samples").equals(DataTrust.SURVEY)
                && DataTrust.classify("wireless_baseline").equals(DataTrust.BASELINES)
                && DataTrust.classify("error_log").equals(DataTrust.LOGS), "trust survey/baseline/log keys");
        check(DataTrust.classify("pro_mode").equals(DataTrust.SETTINGS)
                && DataTrust.classify("check_3").equals(DataTrust.SETTINGS)
                && DataTrust.classify("mystery").equals(DataTrust.OTHER)
                && DataTrust.classify(null).equals(DataTrust.OTHER), "trust settings/other/null keys");
        java.util.Map<String,Object> stored = new java.util.HashMap<>();
        stored.put("scan_history", "abcd"); stored.put("pro_mode", Boolean.TRUE);
        stored.put("mystery", "xy");
        java.util.List<DataTrust.CategoryStat> trustStats = DataTrust.summarize(stored);
        check(trustStats.size() == 3 && DataTrust.totalBytes(trustStats) == 4 + 8 + 2, "trust summary counts and bytes");
        check(DataTrust.summarize(null).isEmpty()
                && DataTrust.dashboardText(null, false).contains("No stored data yet"), "trust empty dashboard");
        check(DataTrust.dashboardText(stored, false).contains("never stored")
                && DataTrust.dashboardText(stored, true).contains("على جهازك فقط"), "trust local-only guarantee both languages");
        check(DataTrust.permissions().length == 7
                && DataTrust.permissionText(false).contains("ACCESS_FINE_LOCATION")
                && DataTrust.permissionText(true).contains("INTERNET"), "trust permission explanations");
        check(DataTrust.redact("at 192.168.1.1 mac AA:BB:CC:DD:EE:FF end")
                .equals("at [ip] mac [mac] end") && DataTrust.redact(null).isEmpty(), "trust redaction ip/mac");
        String log = "";
        for (int i = 0; i < 5; i++) log = DataTrust.appendError(log, 1000L + i, "main", "java.lang.Exception", "boom " + i, 3);
        check(DataTrust.errorLines(log).size() == 3
                && DataTrust.errorLines(log).get(2).contains("boom 4"), "error log capped to newest");
        String tricky = DataTrust.appendError("", 42L, "main", "E", "a|b\nc 10.0.0.5", 20);
        check(DataTrust.errorLines(tricky).size() == 1 && !tricky.contains("10.0.0.5")
                && DataTrust.errorLogText(tricky, false).contains("a|b"), "error log escapes and redacts");
        check(DataTrust.errorLogText("", false).contains("No errors recorded")
                && DataTrust.errorLogText(null, true).contains("لا توجد أخطاء"), "error log empty state both languages");
        check(DataTrust.appendError(null, 1L, null, null, null, 0).startsWith("1||Error|"), "error log null-safe");


        // Monitoring & alerts (v4.9.0)
        check(Monitoring.normalizeInterval(45) == 60
                && Monitoring.normalizeInterval(10000) == 720
                && Monitoring.intervalLabel(60, false).equals("Every hour")
                && Monitoring.intervalLabel(180, true).contains("3"),
                "monitoring interval normalize/labels");
        check(Monitoring.nextRunMs(1000L, 60) == 1000L + 3600000L,
                "monitoring next run");
        check(Monitoring.inQuietHours(23, 23, 7) && Monitoring.inQuietHours(3, 23, 7)
                && !Monitoring.inQuietHours(12, 23, 7)
                && !Monitoring.inQuietHours(7, 23, 7)
                && !Monitoring.inQuietHours(3, 7, 7),
                "monitoring quiet hours wrap/disabled");
        java.util.Set<String> knownMacs = new java.util.HashSet<>(
                java.util.Arrays.asList("aa:bb:cc:dd:ee:ff"));
        java.util.Set<String> seenMacs = new java.util.HashSet<>(
                java.util.Arrays.asList("AA:BB:CC:DD:EE:FF", "11:22:33:44:55:66"));
        java.util.List<Monitoring.Alert> monAlerts = Monitoring.evaluate(
                knownMacs, seenMacs, "", new java.util.HashSet<String>(),
                new java.util.ArrayList<WirelessIntel.Bss>(), 90, 70);
        check(monAlerts.size() == 2
                && monAlerts.get(0).type.equals(Monitoring.NEW_DEVICE)
                && monAlerts.get(1).type.equals(Monitoring.POSTURE_DROP),
                "monitoring new device + posture drop");
        check(Monitoring.evaluate(knownMacs, knownMacs, "",
                new java.util.HashSet<String>(),
                new java.util.ArrayList<WirelessIntel.Bss>(), 80, 75).isEmpty()
                && Monitoring.evaluate(null, null, null, null, null, -1, -1).isEmpty(),
                "monitoring quiet when nothing changed / null-safe");
        java.util.List<WirelessIntel.Bss> rogueBss = java.util.Arrays.asList(
                new WirelessIntel.Bss("HomeNet", "AA:BB:CC:00:00:01",
                        "[WPA2-PSK-CCMP][ESS]", 2437, -70, 20),
                new WirelessIntel.Bss("HomeNet", "11:22:33:00:00:02",
                        "[ESS]", 2437, -40, 20),
                new WirelessIntel.Bss("FreeOpen", "44:55:66:00:00:03",
                        "[ESS]", 2412, -60, 20));
        java.util.Set<String> knownSsids = new java.util.HashSet<>(
                java.util.Arrays.asList("HomeNet"));
        java.util.List<Monitoring.Alert> rogueAlerts = Monitoring.evaluate(
                null, null, "", knownSsids, rogueBss, -1, -1);
        boolean sawRogue = false, sawOpen = false;
        for (Monitoring.Alert a : rogueAlerts) {
            if (a.type.equals(Monitoring.ROGUE_AP)) sawRogue = true;
            if (a.type.equals(Monitoring.NEW_OPEN_NETWORK)) sawOpen = true;
        }
        check(sawRogue && sawOpen, "monitoring rogue AP + new open network");
        String monBaseline = WirelessIntel.encodeBaseline(java.util.Arrays.asList(
                new WirelessIntel.Bss("HomeNet", "AA:BB:CC:00:00:01",
                        "[WPA3-SAE-CCMP][ESS]", 2437, -70, 20)));
        java.util.List<Monitoring.Alert> downAlerts = Monitoring.evaluate(
                null, null, monBaseline, new java.util.HashSet<String>(),
                java.util.Arrays.asList(new WirelessIntel.Bss("HomeNet",
                        "AA:BB:CC:00:00:01", "[ESS]", 2437, -70, 20)), -1, -1);
        check(downAlerts.size() == 1
                && downAlerts.get(0).type.equals(Monitoring.SECURITY_DOWNGRADE)
                && downAlerts.get(0).severity == 3,
                "monitoring security downgrade vs baseline");
        java.util.Map<String,String> cooldown = new java.util.HashMap<>();
        cooldown.put("k", Monitoring.cooldownRecord(1000L, 2));
        java.util.List<Monitoring.Alert> cooled = Monitoring.applyCooldown(
                java.util.Arrays.asList(new Monitoring.Alert("x", "k", 2, ""),
                        new Monitoring.Alert("x", "k2", 3, "")),
                cooldown, 2000L, 3600000L);
        check(cooled.size() == 1 && cooled.get(0).key.equals("k2"),
                "monitoring cooldown suppresses repeat");
        check(Monitoring.applyCooldown(
                java.util.Arrays.asList(new Monitoring.Alert("x", "k", 3, "")),
                cooldown, 2000L, 3600000L).size() == 1,
                "monitoring cooldown yields to severity rise");
        String monHistory = "";
        for (int i = 0; i < 5; i++) {
            monHistory = Monitoring.appendHistory(monHistory, 1000L + i,
                    new Monitoring.Alert(Monitoring.NEW_DEVICE, "k" + i, 2,
                            "MAC " + i), 3);
        }
        check(Monitoring.historyLines(monHistory).size() == 3
                && Monitoring.historyText(monHistory, false).contains("MAC 4")
                && Monitoring.historyText("", true).contains("لا توجد تنبيهات"),
                "monitoring history capped + empty state");
        check(Monitoring.title(Monitoring.ROGUE_AP, true).contains("مارقة")
                && Monitoring.summaryText(new java.util.ArrayList<Monitoring.Alert>(), false)
                        .contains("Nothing new"),
                "monitoring titles/summary both languages");
        check(DataTrust.classify("monitor_history").equals(DataTrust.HISTORY)
                && DataTrust.classify("monitor_enabled").equals(DataTrust.SETTINGS)
                && DataTrust.permissionText(false).contains("POST_NOTIFICATIONS"),
                "trust monitor keys + notification permission");

        System.out.println("ALL " + passed + " TESTS PASSED");
    }
}
