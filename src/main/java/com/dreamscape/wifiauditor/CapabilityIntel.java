package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** Parses advertised Wi-Fi capabilities into user-facing defensive intelligence. */
public final class CapabilityIntel {
    private CapabilityIntel() {}

    public static String generation(String capabilities, int frequency) {
        String c = capabilities == null ? "" : capabilities.toUpperCase(Locale.US);
        if (c.contains("802.11BE") || c.contains("WIFI7") || c.contains("WI-FI 7")) return "Wi-Fi 7";
        if (c.contains("802.11AX") || c.contains("WIFI6") || c.contains("WI-FI 6")) {
            return frequency > 5900 ? "Wi-Fi 6E" : "Wi-Fi 6";
        }
        if (c.contains("802.11AC")) return "Wi-Fi 5";
        if (c.contains("802.11N")) return "Wi-Fi 4";
        if (frequency > 5900) return "6 GHz (generation not advertised)";
        return "Not advertised";
    }

    public static String pmf(String capabilities) {
        String c = capabilities == null ? "" : capabilities.toUpperCase(Locale.US);
        if (c.contains("MFPR") || c.contains("PMF-REQUIRED")) return "Required";
        if (c.contains("MFPC") || c.contains("PMF-CAPABLE")) return "Capable";
        if (c.contains("WPA3") || c.contains("SAE")) return "Expected with WPA3";
        return "Not advertised";
    }

    public static List<String> ciphers(String capabilities) {
        String c = capabilities == null ? "" : capabilities.toUpperCase(Locale.US);
        List<String> out = new ArrayList<>();
        if (c.contains("GCMP")) out.add("GCMP");
        if (c.contains("CCMP")) out.add("CCMP/AES");
        if (c.contains("TKIP")) out.add("TKIP");
        if (c.contains("WEP")) out.add("WEP");
        return out;
    }

    public static List<String> akms(String capabilities) {
        String c = capabilities == null ? "" : capabilities.toUpperCase(Locale.US);
        List<String> out = new ArrayList<>();
        if (c.contains("SAE")) out.add("SAE");
        if (c.contains("EAP")) out.add("802.1X/EAP");
        if (c.contains("PSK")) out.add("PSK");
        if (c.contains("OWE")) out.add("OWE");
        if (c.contains("FT-")) out.add("Fast Transition");
        return out;
    }

    public static int interferenceScore(int sameChannel, int adjacent, int widthMhz, int band) {
        int score = sameChannel * 18 + adjacent * 7;
        if (band == 24 && widthMhz >= 40) score += 25;
        if (widthMhz >= 80) score += 8;
        if (widthMhz >= 160) score += 8;
        return Math.max(0, Math.min(100, score));
    }
}
