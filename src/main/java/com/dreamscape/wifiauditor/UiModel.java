package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.List;

/**
 * Pure presentation logic for the v4.6.0 UI/UX redesign (roadmap stage 1).
 * Nero's permanent UX rule: the app must always stay easy to use —
 * one clear primary action, a plain-language verdict, at most three
 * top actions, and advanced detail behind progressive disclosure
 * (Simple vs Pro). Everything here is deterministic and unit-tested;
 * it never invents scan data, it only phrases real measured counts.
 */
public final class UiModel {
    public enum Verdict { NO_DATA, GOOD, ATTENTION, RISK }

    // Internal tab ids. Legacy ids 0..4 keep their meaning so every
    // existing section, anchor and shortcut keeps working; 5/6/7 are
    // the new Devices / Tools / More destinations.
    public static final int TAB_HOME = 0;
    public static final int TAB_ANALYZE = 1;
    public static final int TAB_SURVEY = 2;
    public static final int TAB_PASSWORD = 3;
    public static final int TAB_HARDEN = 4;
    public static final int TAB_DEVICES = 5;
    public static final int TAB_TOOLS = 6;
    public static final int TAB_MORE = 7;

    /** Bottom navigation order: Home, Devices, Analyze, Tools, More. */
    public static int tabForNav(int navIndex) {
        switch (navIndex) {
            case 0: return TAB_HOME;
            case 1: return TAB_DEVICES;
            case 2: return TAB_ANALYZE;
            case 3: return TAB_TOOLS;
            case 4: return TAB_MORE;
            default: return TAB_HOME;
        }
    }

    /** Which bottom-nav item is highlighted for an internal tab.
     *  Survey/Password/Harden live under Tools. */
    public static int navIndexForTab(int tab) {
        switch (tab) {
            case TAB_HOME: return 0;
            case TAB_DEVICES: return 1;
            case TAB_ANALYZE: return 2;
            case TAB_SURVEY:
            case TAB_PASSWORD:
            case TAB_HARDEN:
            case TAB_TOOLS: return 3;
            case TAB_MORE: return 4;
            default: return 0;
        }
    }

    public static int clampTab(int tab) {
        return Math.max(0, Math.min(TAB_MORE, tab));
    }

    /**
     * Plain-language verdict from real scan counts.
     * connectedScore is -1 when the connected network is not in results.
     */
    public static Verdict verdict(int networks, int avgScore, int risky,
                                  int suspicious, int connectedScore) {
        if (networks <= 0) return Verdict.NO_DATA;
        if (suspicious > 0) return Verdict.RISK;
        if (connectedScore >= 0 && connectedScore < 40) return Verdict.RISK;
        if (avgScore < 45) return Verdict.RISK;
        if (risky > 0 || avgScore < 75
                || (connectedScore >= 0 && connectedScore < 70)) {
            return Verdict.ATTENTION;
        }
        return Verdict.GOOD;
    }

    public static String verdictText(Verdict v, boolean arabic) {
        if (v == null) v = Verdict.NO_DATA;
        switch (v) {
            case GOOD:
                return arabic ? "الوضع جيد بشكل عام"
                        : "Things look good overall";
            case ATTENTION:
                return arabic ? "في حاجات محتاجة انتباهك"
                        : "A few things need your attention";
            case RISK:
                return arabic ? "في خطر محتاج تصلحه دلوقتي"
                        : "There is a risk to fix now";
            default:
                return arabic ? "لسه ما فحصناش"
                        : "No scan yet";
        }
    }

    public static String verdictHint(Verdict v, boolean arabic) {
        if (v == null) v = Verdict.NO_DATA;
        switch (v) {
            case GOOD:
                return arabic
                        ? "مفيش مشاكل واضحة في الشبكات الظاهرة. كمّل بالخطوات اللي تحت لو حابب تطمّن أكتر."
                        : "No clear problems in the visible networks. The steps below help you double-check.";
            case ATTENTION:
                return arabic
                        ? "ابدأ بأول خطوة تحت، وبعدين اعمل فحص تاني عشان تتأكد إنها اتصلحت."
                        : "Start with the first step below, then scan again to confirm it is fixed.";
            case RISK:
                return arabic
                        ? "ابدأ بأول خطوة تحت فورًا، ومتتصلش بأي شبكة مش متأكد منها."
                        : "Start with the first step below right away, and do not join any network you are unsure about.";
            default:
                return arabic
                        ? "اضغط زر الفحص الكبير، وهنقولك النتيجة بكلام بسيط."
                        : "Tap the big scan button and we will explain the result in plain words.";
        }
    }

    /**
     * At most three top actions, most important first, as stable codes.
     * Inputs are real observed facts only.
     */
    public static List<String> topActions(int networks, int risky, int open,
                                          int wps, int suspicious,
                                          int connectedScore,
                                          int connectedLevelDbm,
                                          boolean channelCrowded) {
        List<String> out = new ArrayList<>();
        if (networks <= 0) {
            out.add("SCAN");
            return out;
        }
        if (suspicious > 0) out.add("VERIFY_AP");
        if (connectedScore >= 0 && connectedScore < 70) out.add("FIX_SECURITY");
        else if (open > 0 || risky > 0) out.add("REVIEW_RISKY");
        if (wps > 0) out.add("DISABLE_WPS");
        if (connectedLevelDbm != 0 && connectedLevelDbm < -75) out.add("MOVE_ROUTER");
        if (channelCrowded) out.add("CHANGE_CHANNEL");
        String[] fill = {"CHECK_DEVICES", "HARDEN_ROUTER", "TEST_PASSWORD"};
        for (String code : fill) {
            if (out.size() >= 3) break;
            if (!out.contains(code)) out.add(code);
        }
        while (out.size() > 3) out.remove(out.size() - 1);
        return out;
    }

    public static String actionText(String code, boolean arabic, int bestChannel) {
        if (code == null) code = "";
        switch (code) {
            case "SCAN":
                return arabic ? "افحص الشبكات دلوقتي" : "Scan the networks now";
            case "VERIFY_AP":
                return arabic
                        ? "تأكد من الشبكة المكررة المشبوهة قبل ما تتصل بيها"
                        : "Verify the suspicious duplicate network before joining it";
            case "FIX_SECURITY":
                return arabic
                        ? "قوّي حماية شبكتك الحالية من إعدادات الراوتر (WPA3 أو WPA2 قوي)"
                        : "Strengthen your current network in the router settings (WPA3 or strong WPA2)";
            case "REVIEW_RISKY":
                return arabic
                        ? "راجع الشبكات الضعيفة أو المفتوحة الظاهرة ومتتصلش بيها"
                        : "Review the weak or open networks shown and do not join them";
            case "DISABLE_WPS":
                return arabic
                        ? "اقفل WPS من إعدادات الراوتر بتاعك"
                        : "Turn WPS off in your router settings";
            case "MOVE_ROUTER":
                return arabic
                        ? "إشارة شبكتك ضعيفة: قرّب الراوتر أو غيّر مكانه"
                        : "Your signal is weak: move the router closer or to a better spot";
            case "CHANGE_CHANNEL":
                return arabic
                        ? "غيّر قناة الواي فاي لقناة أهدى (المقترحة: " + bestChannel + ")"
                        : "Switch your Wi-Fi channel to a quieter one (suggested: " + bestChannel + ")";
            case "CHECK_DEVICES":
                return arabic
                        ? "شوف الأجهزة المتصلة بشبكتك وتأكد إنك عارفها كلها"
                        : "Check the devices on your network and make sure you know them all";
            case "HARDEN_ROUTER":
                return arabic
                        ? "كمّل قائمة تحصين الراوتر خطوة بخطوة"
                        : "Work through the router hardening checklist step by step";
            case "TEST_PASSWORD":
                return arabic
                        ? "اختبر قوة كلمة مرور شبكتك"
                        : "Test how strong your Wi-Fi password is";
            default:
                return arabic ? "راجع النتيجة" : "Review the result";
        }
    }

    /** Progressive disclosure: detail shows in Pro mode, or when the
     *  user explicitly expands it in Simple mode. */
    public static boolean detailsVisible(boolean proMode, boolean expanded) {
        return proMode || expanded;
    }

    /** Minimum touch target: never below the 48dp accessibility floor. */
    public static int touchTargetDp(int requestedDp) {
        return Math.max(48, requestedDp);
    }

    private UiModel() {}
}
