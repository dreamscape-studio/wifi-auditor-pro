package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Channel & coverage visuals engine (parity stage 18, v4.5.0).
 *
 * Pure, offline maths behind the spectrum graph, the coverage heatmap and
 * the AP-placement advice. Everything is derived only from scan results
 * and site-survey samples the user actually recorded: no simulated APs,
 * no invented positions. A survey "location" is a user-named place, not a
 * GPS coordinate, so the heatmap is a labelled grid of those places in
 * first-seen order — it is explicitly NOT a floor plan and must never be
 * presented as one. Channel load is a signal-weighted overlap estimate,
 * not measured airtime.
 */
public final class ChannelVisuals {
    private ChannelVisuals() {}

    /** One observed BSS as a spectrum span. */
    public static final class Span {
        public final String ssid;
        public final int centerMhz;
        public final int widthMhz;
        public final int levelDbm;
        public final int channel;
        public Span(String ssid, int centerMhz, int widthMhz, int levelDbm) {
            this.ssid = ssid == null ? "" : ssid;
            this.centerMhz = centerMhz;
            this.widthMhz = widthMhz <= 0 ? 20 : widthMhz;
            this.levelDbm = levelDbm;
            this.channel = AuditEngine.channelFromFrequency(centerMhz);
        }
        public int lowMhz() { return centerMhz - widthMhz / 2; }
        public int highMhz() { return centerMhz + widthMhz / 2; }
        public String band() { return AuditEngine.band(centerMhz); }
    }

    public static List<Span> spansForBand(List<Span> spans, String band) {
        List<Span> out = new ArrayList<>();
        if (spans == null) return out;
        for (Span s : spans) if (s.band().equals(band)) out.add(s);
        Collections.sort(out, new Comparator<Span>() {
            @Override public int compare(Span a, Span b) {
                return Integer.compare(a.centerMhz, b.centerMhz);
            }
        });
        return out;
    }

    /** Frequency window a band graph should show, from real band edges. */
    public static int[] bandWindowMhz(String band) {
        if ("2.4 GHz".equals(band)) return new int[]{2400, 2484};
        if ("5 GHz".equals(band)) return new int[]{5150, 5895};
        if ("6 GHz".equals(band)) return new int[]{5925, 7125};
        return new int[]{0, 0};
    }

    /**
     * Signal-weighted overlap load on a candidate channel: each AP adds
     * weight = overlapFraction × signalWeight, where signalWeight maps
     * -30 dBm→1.0 and -90 dBm→0 linearly. Estimate only.
     */
    public static double channelLoad(List<Span> spans, int candidateCenterMhz, int candidateWidthMhz) {
        if (spans == null) return 0;
        double load = 0;
        int cLow = candidateCenterMhz - candidateWidthMhz / 2;
        int cHigh = candidateCenterMhz + candidateWidthMhz / 2;
        for (Span s : spans) {
            int overlap = Math.min(cHigh, s.highMhz()) - Math.max(cLow, s.lowMhz());
            if (overlap <= 0) continue;
            double frac = (double) overlap / Math.max(1, candidateWidthMhz);
            double sig = Math.max(0, Math.min(1, (s.levelDbm + 90) / 60.0));
            load += frac * sig;
        }
        return load;
    }

    public static int centerMhz(String band, int channel) {
        if ("2.4 GHz".equals(band)) {
            if (channel == 14) return 2484;
            return 2407 + channel * 5;
        }
        if ("6 GHz".equals(band)) return 5950 + channel * 5;
        return 5000 + channel * 5; // 5 GHz
    }

    /** Candidate channels worth recommending per band (non-overlapping first). */
    public static int[] candidateChannels(String band) {
        if ("2.4 GHz".equals(band)) return new int[]{1, 6, 11};
        if ("6 GHz".equals(band)) return new int[]{5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229};
        // 5 GHz common non-DFS 20 MHz channels.
        return new int[]{36, 40, 44, 48, 149, 153, 157, 161, 165};
    }

    public static final class ChannelAdvice {
        public final String band;
        public final int bestChannel;
        public final double bestLoad;
        public final int worstChannel;
        public final double worstLoad;
        public final int apCount;
        ChannelAdvice(String band, int best, double bestLoad, int worst, double worstLoad, int apCount) {
            this.band = band; this.bestChannel = best; this.bestLoad = bestLoad;
            this.worstChannel = worst; this.worstLoad = worstLoad; this.apCount = apCount;
        }
    }

    /** Best/worst candidate channel in a band; null when band has no APs. */
    public static ChannelAdvice adviseBand(List<Span> spans, String band) {
        List<Span> inBand = spansForBand(spans, band);
        if (inBand.isEmpty()) return null;
        int width = "2.4 GHz".equals(band) ? 20 : 80;
        int best = -1, worst = -1;
        double bestLoad = Double.MAX_VALUE, worstLoad = -1;
        for (int ch : candidateChannels(band)) {
            double load = channelLoad(inBand, centerMhz(band, ch), width);
            if (load < bestLoad) { bestLoad = load; best = ch; }
            if (load > worstLoad) { worstLoad = load; worst = ch; }
        }
        return new ChannelAdvice(band, best, bestLoad, worst, worstLoad, inBand.size());
    }

    // ---- Coverage heatmap from survey samples ----

    public static final class Cell {
        public final String location;
        public final int samples;
        public final int avgLevel;
        public final int minLevel;
        public final int maxLevel;
        /** 0 excellent … 3 very poor, same thresholds as SurveyStore. */
        public final int bucket;
        Cell(String location, int samples, int avg, int min, int max) {
            this.location = location; this.samples = samples; this.avgLevel = avg;
            this.minLevel = min; this.maxLevel = max;
            this.bucket = avg >= -55 ? 0 : avg >= -67 ? 1 : avg >= -75 ? 2 : 3;
        }
    }

    /** Heatmap cells in first-seen location order (not a floor plan). */
    public static List<Cell> heatmapCells(List<SurveyStore.Sample> samples) {
        List<Cell> out = new ArrayList<>();
        if (samples == null) return out;
        for (Map.Entry<String, int[]> e : SurveyStore.byLocation(samples).entrySet()) {
            int[] a = e.getValue();
            if (a[0] == 0) continue;
            out.add(new Cell(e.getKey(), a[0], Math.round((float) a[1] / a[0]), a[2], a[3]));
        }
        return out;
    }

    /** Grid columns for n cells: near-square, capped at 4 for readability. */
    public static int gridColumns(int cells) {
        if (cells <= 1) return 1;
        if (cells <= 4) return 2;
        if (cells <= 9) return 3;
        return 4;
    }

    // ---- Signal over time ----

    public static final class Trend {
        public final int points;
        public final int firstLevel, lastLevel, minLevel, maxLevel, avgLevel;
        /** dB change last-vs-first; positive = improving. */
        public final int deltaDb;
        Trend(int points, int first, int last, int min, int max, int avg) {
            this.points = points; this.firstLevel = first; this.lastLevel = last;
            this.minLevel = min; this.maxLevel = max; this.avgLevel = avg;
            this.deltaDb = last - first;
        }
    }

    /** Trend for one location (or all when location is null), time-ordered. */
    public static Trend signalTrend(List<SurveyStore.Sample> samples, String location) {
        if (samples == null) return null;
        List<SurveyStore.Sample> sel = new ArrayList<>();
        for (SurveyStore.Sample s : samples) {
            if (location == null || location.equals(s.location)) sel.add(s);
        }
        if (sel.isEmpty()) return null;
        Collections.sort(sel, new Comparator<SurveyStore.Sample>() {
            @Override public int compare(SurveyStore.Sample a, SurveyStore.Sample b) {
                return Long.compare(a.time, b.time);
            }
        });
        int min = Integer.MAX_VALUE, max = Integer.MIN_VALUE;
        long sum = 0;
        for (SurveyStore.Sample s : sel) {
            min = Math.min(min, s.level); max = Math.max(max, s.level); sum += s.level;
        }
        return new Trend(sel.size(), sel.get(0).level, sel.get(sel.size() - 1).level,
                min, max, Math.round((float) sum / sel.size()));
    }

    // ---- AP placement advice from real survey cells ----

    /**
     * Honest placement advice: names the weakest measured places and what
     * to try. Never claims a position it cannot know.
     */
    public static List<String> placementAdvice(List<Cell> cells, boolean arabic) {
        List<String> out = new ArrayList<>();
        if (cells == null || cells.isEmpty()) {
            out.add(arabic
                    ? "لا توجد عينات مسح موقعي بعد؛ سجّل قياسات من أماكن مختلفة أولًا."
                    : "No site-survey samples yet; record measurements from different places first.");
            return out;
        }
        List<Cell> sorted = new ArrayList<>(cells);
        Collections.sort(sorted, new Comparator<Cell>() {
            @Override public int compare(Cell a, Cell b) {
                return Integer.compare(a.avgLevel, b.avgLevel);
            }
        });
        Cell weakest = sorted.get(0);
        Cell strongest = sorted.get(sorted.size() - 1);
        if (weakest.bucket <= 1) {
            out.add(arabic
                    ? "التغطية المقاسة جيدة في كل الأماكن المسجلة (أضعفها «" + weakest.location
                            + "» بمتوسط " + weakest.avgLevel + " dBm)؛ لا حاجة لنقل نقطة الوصول."
                    : "Measured coverage is good everywhere recorded (weakest: \"" + weakest.location
                            + "\" averaging " + weakest.avgLevel + " dBm); no need to move the access point.");
            return out;
        }
        out.add(arabic
                ? "أضعف تغطية مقاسة في «" + weakest.location + "» (متوسط " + weakest.avgLevel
                        + " dBm)، وأقواها في «" + strongest.location + "» (" + strongest.avgLevel + " dBm)."
                : "Weakest measured coverage is at \"" + weakest.location + "\" (avg " + weakest.avgLevel
                        + " dBm); strongest at \"" + strongest.location + "\" (" + strongest.avgLevel + " dBm).");
        out.add(arabic
                ? "جرّب نقل الراوتر/نقطة الوصول أقرب إلى «" + weakest.location
                        + "» وبعيدًا عن الجدران السميكة والمعادن، وارفعه عن الأرض، ثم أعد القياس من نفس الأماكن وقارن."
                : "Try moving the router/AP closer to \"" + weakest.location
                        + "\", away from thick walls and metal, raised off the floor; then re-measure the same places and compare.");
        int weakCount = 0;
        for (Cell c : cells) if (c.bucket >= 2) weakCount++;
        if (weakCount >= 2) {
            out.add(arabic
                    ? weakCount + " أماكن ضعيفة أو أسوأ؛ إن لم يكفِ النقل، نقطة وصول إضافية (أو Mesh) قرب المنطقة الضعيفة أفضل من مقوّي إشارة رخيص."
                    : weakCount + " places are weak or worse; if moving is not enough, an extra access point (or mesh node) near the weak area beats a cheap repeater.");
        }
        out.add(arabic
                ? "ملحوظة: الأماكن أسماء كتبتها أنت، لا إحداثيات؛ النصيحة مبنية على قياساتك فقط."
                : "Note: places are names you typed, not coordinates; this advice uses only your measurements.");
        return out;
    }

    public static String reportSection(List<Span> spans, List<SurveyStore.Sample> samples,
                                       boolean arabic) {
        StringBuilder b = new StringBuilder();
        b.append("\n").append(arabic ? "== رسوم القنوات والتغطية ==" : "== Channel & coverage visuals ==").append("\n");
        boolean any = false;
        for (String band : new String[]{"2.4 GHz", "5 GHz", "6 GHz"}) {
            ChannelAdvice a = adviseBand(spans, band);
            if (a == null) continue;
            any = true;
            b.append(band).append(": ").append(a.apCount)
                    .append(arabic ? " شبكة؛ أقل قناة ازدحامًا " : " APs; least-loaded channel ")
                    .append(a.bestChannel)
                    .append(arabic ? " (حمل تقديري " : " (estimated load ")
                    .append(String.format(java.util.Locale.US, "%.2f", a.bestLoad)).append("), ")
                    .append(arabic ? "الأكثر ازدحامًا " : "most-loaded ")
                    .append(a.worstChannel).append("\n");
        }
        if (!any) {
            b.append(arabic ? "لا نتائج فحص بعد.\n" : "No scan results yet.\n");
        }
        List<Cell> cells = heatmapCells(samples);
        if (!cells.isEmpty()) {
            b.append(arabic ? "خريطة التغطية (أماكن مسجلة، ليست مخططًا):\n"
                    : "Coverage grid (recorded places, not a floor plan):\n");
            for (Cell c : cells) {
                b.append("- ").append(c.location).append(": ").append(c.avgLevel)
                        .append(" dBm (").append(c.samples).append(arabic ? " عينة، " : " samples, ")
                        .append(SurveyStore.coverageLabel(c.avgLevel, arabic)).append(")\n");
            }
            for (String line : placementAdvice(cells, arabic)) b.append("• ").append(line).append("\n");
        }
        b.append(arabic
                ? "الحمل تقدير من قوة الإشارة وتداخل القنوات، وليس قياسًا لزمن البث الفعلي.\n"
                : "Load is an estimate from signal strength and channel overlap, not measured airtime.\n");
        return b.toString();
    }
}
