package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Pure site-survey aggregation and CSV generation. */
public final class SurveyStore {
    private SurveyStore() {}

    public static class Sample {
        public final long time;
        public final String location, ssid, bssid;
        public final int level, frequency, channel, score;
        public Sample(long time, String location, String ssid, String bssid,
                      int level, int frequency, int channel, int score) {
            this.time = time; this.location = location; this.ssid = ssid; this.bssid = bssid;
            this.level = level; this.frequency = frequency; this.channel = channel; this.score = score;
        }
        public String encode() {
            return time + "\t" + clean(location) + "\t" + clean(ssid) + "\t" + clean(bssid)
                    + "\t" + level + "\t" + frequency + "\t" + channel + "\t" + score;
        }
        public static Sample decode(String line) {
            String[] p = line.split("\t", -1);
            if (p.length != 8) return null;
            try {
                return new Sample(Long.parseLong(p[0]), p[1], p[2], p[3],
                        Integer.parseInt(p[4]), Integer.parseInt(p[5]),
                        Integer.parseInt(p[6]), Integer.parseInt(p[7]));
            } catch (Exception e) { return null; }
        }
        private static String clean(String s) {
            return s == null ? "" : s.replace("\t", " ").replace("\n", " ").replace("\r", " ");
        }
    }

    public static List<Sample> parse(String data) {
        List<Sample> out = new ArrayList<>();
        if (data == null) return out;
        for (String line : data.split("\n")) {
            Sample s = Sample.decode(line);
            if (s != null) out.add(s);
        }
        return out;
    }

    public static String encodeAll(List<Sample> samples) {
        StringBuilder sb = new StringBuilder();
        int start = Math.max(0, samples.size() - 2000);
        for (int i = start; i < samples.size(); i++) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(samples.get(i).encode());
        }
        return sb.toString();
    }

    public static Map<String, int[]> byLocation(List<Sample> samples) {
        // location -> count, sumLevel, minLevel, maxLevel, sumScore
        Map<String, int[]> map = new LinkedHashMap<>();
        for (Sample s : samples) {
            int[] a = map.get(s.location);
            if (a == null) {
                a = new int[]{0, 0, Integer.MAX_VALUE, Integer.MIN_VALUE, 0};
                map.put(s.location, a);
            }
            a[0]++; a[1] += s.level;
            a[2] = Math.min(a[2], s.level);
            a[3] = Math.max(a[3], s.level);
            a[4] += s.score;
        }
        return map;
    }

    public static String coverageLabel(int avgLevel, boolean arabic) {
        if (avgLevel >= -55) return arabic ? "ممتازة" : "Excellent";
        if (avgLevel >= -67) return arabic ? "جيدة" : "Good";
        if (avgLevel >= -75) return arabic ? "ضعيفة" : "Weak";
        return arabic ? "سيئة جدًا" : "Very poor";
    }

    public static String csv(List<Sample> samples) {
        StringBuilder sb = new StringBuilder("time_ms,location,ssid,bssid,level_dbm,frequency_mhz,channel,security_score\n");
        for (Sample s : samples) {
            sb.append(s.time).append(',').append(AdvancedAudit.csvCell(s.location)).append(',')
                    .append(AdvancedAudit.csvCell(s.ssid)).append(',').append(AdvancedAudit.csvCell(s.bssid)).append(',')
                    .append(s.level).append(',').append(s.frequency).append(',')
                    .append(s.channel).append(',').append(s.score).append('\n');
        }
        return sb.toString();
    }
}
