package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Wireless protocol intelligence (roadmap stage 4, v4.2.0): WPA2/WPA3
 * transition analysis, band-environment summary, multi-signal rogue-AP
 * suspicion, configuration-change detection against a saved baseline, and
 * a 5 GHz channel recommendation. Passive analysis of advertised scan
 * results only: nothing here joins a network or proves an AP is rogue —
 * suspicion requires at least two independent signals and is always
 * labelled "possible, verify", never confirmed.
 */
public final class WirelessIntel {
    private WirelessIntel() {}

    public static final class Bss {
        public final String ssid;
        public final String bssid;
        public final String capabilities;
        public final int frequency;
        public final int level;
        public final int widthMhz;

        public Bss(String ssid, String bssid, String capabilities,
                   int frequency, int level, int widthMhz) {
            this.ssid = ssid == null ? "" : ssid;
            this.bssid = bssid == null ? "" : bssid.toUpperCase(Locale.US);
            this.capabilities = capabilities == null ? "" : capabilities;
            this.frequency = frequency;
            this.level = level;
            this.widthMhz = widthMhz <= 0 ? 20 : widthMhz;
        }

        public AuditEngine.Result audit() { return AuditEngine.analyze(capabilities); }
        public int channel() { return AuditEngine.channelFromFrequency(frequency); }
        public String band() { return AuditEngine.band(frequency); }
        /** First three octets (vendor OUI), or "" when malformed. */
        public String oui() {
            String[] p = bssid.split(":");
            return p.length == 6 ? p[0] + ":" + p[1] + ":" + p[2] : "";
        }
        /** Locally-administered bit: randomized/virtual MAC, OUI is meaningless. */
        public boolean locallyAdministered() {
            try {
                return (Integer.parseInt(bssid.substring(0, 2), 16) & 0x02) != 0;
            } catch (RuntimeException e) {
                return false;
            }
        }
    }

    public static final class Summary {
        public int total;
        public int band24, band5, band6;
        public int transition;
        public int wpa3Only;
        public int pmfRequired, pmfCapable, pmfExpected, pmfAbsent;
        public int strongestLevel = -127;
        public String strongestSsid = "";
    }

    public static Summary summarize(List<Bss> list) {
        Summary s = new Summary();
        if (list == null) return s;
        for (Bss b : list) {
            s.total++;
            if (b.frequency >= 2400 && b.frequency < 2500) s.band24++;
            else if (b.frequency >= 4900 && b.frequency < 5925) s.band5++;
            else if (b.frequency >= 5925) s.band6++;
            AuditEngine.Result a = b.audit();
            if (a.transition) s.transition++;
            if (a.wpa3 && !a.transition) s.wpa3Only++;
            String pmf = CapabilityIntel.pmf(b.capabilities);
            if ("Required".equals(pmf)) s.pmfRequired++;
            else if ("Capable".equals(pmf)) s.pmfCapable++;
            else if ("Expected with WPA3".equals(pmf)) s.pmfExpected++;
            else s.pmfAbsent++;
            if (b.level > s.strongestLevel) {
                s.strongestLevel = b.level;
                s.strongestSsid = b.ssid;
            }
        }
        return s;
    }

    // ---- Multi-signal rogue-AP suspicion ----

    public static final class RogueSignal {
        public final String ssid;
        public final List<String> signals = new ArrayList<>();
        public int score;
        RogueSignal(String ssid) { this.ssid = ssid; }
        /** Suspicion needs at least two independent signals. */
        public boolean suspicious() { return signals.size() >= 2; }
    }

    /**
     * Groups BSSIDs by SSID and looks for independent divergence signals:
     * an open/weaker clone of a secured SSID, a large security-score spread,
     * different vendor OUIs (excluding locally-administered MACs), and a
     * much stronger weaker-security twin (classic evil-twin placement).
     * Legitimate multi-AP deployments can trigger these; the result is a
     * prompt to verify, never proof.
     */
    public static List<RogueSignal> rogueSignals(List<Bss> list) {
        List<RogueSignal> out = new ArrayList<>();
        if (list == null) return out;
        Map<String, List<Bss>> bySsid = new LinkedHashMap<>();
        for (Bss b : list) {
            if (b.ssid.isEmpty()) continue;
            List<Bss> g = bySsid.get(b.ssid);
            if (g == null) { g = new ArrayList<>(); bySsid.put(b.ssid, g); }
            g.add(b);
        }
        for (Map.Entry<String, List<Bss>> e : bySsid.entrySet()) {
            List<Bss> g = e.getValue();
            if (g.size() < 2) continue;
            RogueSignal r = new RogueSignal(e.getKey());
            int minScore = 100, maxScore = 0;
            boolean anyOpen = false, anySecured = false;
            Bss weakest = null, strongestSecured = null;
            java.util.Set<String> ouis = new java.util.HashSet<>();
            for (Bss b : g) {
                AuditEngine.Result a = b.audit();
                minScore = Math.min(minScore, a.score);
                maxScore = Math.max(maxScore, a.score);
                if (a.open || a.wep) anyOpen = true; else anySecured = true;
                if (weakest == null || a.score < weakest.audit().score) weakest = b;
                if (!a.open && !a.wep && (strongestSecured == null
                        || b.level > strongestSecured.level)) strongestSecured = b;
                if (!b.locallyAdministered() && !b.oui().isEmpty()) ouis.add(b.oui());
            }
            if (anyOpen && anySecured) {
                r.signals.add("open-or-WEP clone of a secured SSID");
                r.score += 40;
            }
            if (maxScore - minScore >= 40) {
                r.signals.add("security-score spread " + minScore + "–" + maxScore);
                r.score += 25;
            }
            if (ouis.size() >= 2) {
                r.signals.add(ouis.size() + " different vendor OUIs");
                r.score += 15;
            }
            if (weakest != null && strongestSecured != null && weakest != strongestSecured
                    && weakest.audit().score < strongestSecured.audit().score
                    && weakest.level >= strongestSecured.level + 15) {
                r.signals.add("weaker-security twin is ≥15 dB stronger than the secured AP");
                r.score += 20;
            }
            if (!r.signals.isEmpty()) out.add(r);
        }
        Collections.sort(out, (a, b) -> b.score - a.score);
        return out;
    }

    // ---- Configuration-change detection ----

    /** Baseline encoding: one "BSSID|security|channel|frequency" per line. */
    public static String encodeBaseline(List<Bss> list) {
        StringBuilder b = new StringBuilder();
        if (list != null) for (Bss x : list) {
            if (x.bssid.isEmpty()) continue;
            if (b.length() > 0) b.append('\n');
            b.append(x.bssid).append('|').append(x.audit().security)
             .append('|').append(x.channel()).append('|').append(x.frequency);
        }
        return b.toString();
    }

    public static final class Change {
        public final String bssid;
        public final String detail;
        public final boolean downgrade;
        Change(String bssid, String detail, boolean downgrade) {
            this.bssid = bssid; this.detail = detail; this.downgrade = downgrade;
        }
    }

    private static int securityRank(String security) {
        if (security == null) return 0;
        if (security.startsWith("WPA3-Enterprise")) return 6;
        if (security.equals("WPA3")) return 5;
        if (security.equals("WPA2/WPA3")) return 4;
        if (security.contains("Enterprise")) return 4;
        if (security.equals("WPA2") || security.equals("RSN")) return 3;
        if (security.equals("OWE")) return 2;
        if (security.equals("WPA")) return 1;
        return 0; // Open / WEP / unknown
    }

    /** Compares current scan to a saved baseline; only BSSIDs in both are compared. */
    public static List<Change> configChanges(String baseline, List<Bss> current) {
        List<Change> out = new ArrayList<>();
        if (baseline == null || baseline.isEmpty() || current == null) return out;
        Map<String, String[]> base = new LinkedHashMap<>();
        for (String line : baseline.split("\n")) {
            String[] p = line.split("\\|", -1);
            if (p.length == 4) base.put(p[0].toUpperCase(Locale.US), p);
        }
        for (Bss b : current) {
            String[] p = base.get(b.bssid);
            if (p == null) continue;
            String nowSecurity = b.audit().security;
            if (!p[1].equals(nowSecurity)) {
                boolean down = securityRank(nowSecurity) < securityRank(p[1]);
                out.add(new Change(b.bssid,
                        "security " + p[1] + " → " + nowSecurity, down));
            }
            int baseChannel;
            try { baseChannel = Integer.parseInt(p[2]); }
            catch (NumberFormatException ex) { baseChannel = -1; }
            if (baseChannel > 0 && b.channel() > 0 && baseChannel != b.channel()) {
                out.add(new Change(b.bssid,
                        "channel " + baseChannel + " → " + b.channel(), false));
            }
        }
        return out;
    }

    // ---- 5 GHz channel recommendation ----

    /** Commonly non-DFS 5 GHz channels; availability varies by country. */
    public static final int[] CHANNELS_5GHZ = {36, 40, 44, 48, 149, 153, 157, 161};

    /** Signal-weighted overlap load for a candidate 20 MHz channel. */
    public static double channelLoad5(List<Bss> list, int channel) {
        double center = 5000 + 5.0 * channel;
        double load = 0;
        if (list == null) return 0;
        for (Bss b : list) {
            if (b.frequency < 4900 || b.frequency >= 5925) continue;
            double halfSpan = (b.widthMhz + 20) / 2.0;
            if (Math.abs(b.frequency - center) < halfSpan) {
                // -90 dBm ≈ 1 unit, each +10 dB ×10, capped to avoid one AP dominating.
                load += Math.min(1000.0, Math.pow(10.0, (b.level + 90) / 10.0));
            }
        }
        return load;
    }

    /** Least-loaded candidate channel, or -1 when no 5 GHz AP is visible. */
    public static int bestChannel5(List<Bss> list) {
        boolean any5 = false;
        if (list != null) for (Bss b : list)
            if (b.frequency >= 4900 && b.frequency < 5925) { any5 = true; break; }
        if (!any5) return -1;
        int best = CHANNELS_5GHZ[0];
        double bestLoad = Double.MAX_VALUE;
        for (int ch : CHANNELS_5GHZ) {
            double load = channelLoad5(list, ch);
            if (load < bestLoad) { bestLoad = load; best = ch; }
        }
        return best;
    }

    public static String reportSection(List<Bss> list, List<Change> changes, boolean arabic) {
        Summary s = summarize(list);
        StringBuilder b = new StringBuilder();
        b.append(arabic ? "\nذكاء البروتوكول اللاسلكي:\n" : "\nWireless protocol intelligence:\n");
        b.append(arabic
                ? "النطاقات: 2.4GHz=" + s.band24 + "، 5GHz=" + s.band5 + "، 6GHz=" + s.band6
                        + " • WPA2/WPA3 انتقالي=" + s.transition + " • WPA3 وحده=" + s.wpa3Only + "\n"
                : "Bands: 2.4GHz=" + s.band24 + ", 5GHz=" + s.band5 + ", 6GHz=" + s.band6
                        + " • WPA2/WPA3 transition=" + s.transition + " • WPA3-only=" + s.wpa3Only + "\n");
        b.append(arabic
                ? "PMF: مطلوب=" + s.pmfRequired + "، قادر=" + s.pmfCapable
                        + "، متوقع مع WPA3=" + s.pmfExpected + "، غائب/غير معلن=" + s.pmfAbsent + "\n"
                : "PMF: required=" + s.pmfRequired + ", capable=" + s.pmfCapable
                        + ", expected with WPA3=" + s.pmfExpected + ", absent/undeclared=" + s.pmfAbsent + "\n");
        int best5 = bestChannel5(list);
        if (best5 > 0) b.append(arabic
                ? "أقل قناة 5GHz ازدحامًا (من غير DFS الشائعة): " + best5
                        + " — التوفر يختلف حسب الدولة.\n"
                : "Least-loaded common non-DFS 5 GHz channel: " + best5
                        + " — availability varies by country.\n");
        for (RogueSignal r : rogueSignals(list)) {
            b.append(arabic
                    ? "احتمال نقطة وصول مارقة (تحقق بنفسك، ليس إثباتًا): " + r.ssid
                            + " — إشارات: " + String.join("؛ ", r.signals) + "\n"
                    : "Possible rogue AP (verify yourself, not proof): " + r.ssid
                            + " — signals: " + String.join("; ", r.signals) + "\n");
        }
        if (changes != null) for (Change ch : changes) {
            b.append(arabic
                    ? "تغيّر إعداد منذ خط الأساس: " + ch.bssid + " " + ch.detail
                            + (ch.downgrade ? " (خفض أمان!)" : "") + "\n"
                    : "Configuration change since baseline: " + ch.bssid + " " + ch.detail
                            + (ch.downgrade ? " (security downgrade!)" : "") + "\n");
        }
        return b.toString();
    }
}
