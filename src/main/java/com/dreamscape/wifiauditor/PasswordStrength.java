package com.dreamscape.wifiauditor;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Local-only strength estimate for a password the user owns. */
public final class PasswordStrength {
    private PasswordStrength() {}

    public static final class Result {
        public final int score;
        public final double entropyBits;
        public final List<String> advice;

        Result(int score, double entropyBits, List<String> advice) {
            this.score = score;
            this.entropyBits = entropyBits;
            this.advice = advice;
        }
    }

    private static final Set<String> COMMON = new HashSet<>();
    static {
        String[] words = {
            "password", "password1", "password123", "123456", "12345678", "123456789",
            "qwerty", "qwerty123", "admin", "admin123", "letmein", "welcome",
            "wifi1234", "internet", "changeme", "default", "router", "homewifi"
        };
        for (String w : words) COMMON.add(w);
    }

    public static Result evaluate(String password, boolean arabic) {
        String p = password == null ? "" : password;
        List<String> advice = new ArrayList<>();
        if (p.isEmpty()) {
            advice.add(arabic ? "اكتب كلمة مرور شبكتك لفحص قوتها محليًا."
                    : "Enter your own Wi-Fi passphrase to check it locally.");
            return new Result(0, 0, advice);
        }

        boolean lower = false, upper = false, digit = false, symbol = false, space = false;
        Set<Character> unique = new HashSet<>();
        int repeats = 0;
        int sequences = 0;
        for (int i = 0; i < p.length(); i++) {
            char c = p.charAt(i);
            unique.add(c);
            if (Character.isLowerCase(c)) lower = true;
            else if (Character.isUpperCase(c)) upper = true;
            else if (Character.isDigit(c)) digit = true;
            else if (Character.isWhitespace(c)) space = true;
            else symbol = true;
            if (i > 0 && c == p.charAt(i - 1)) repeats++;
            if (i > 1) {
                int a = p.charAt(i - 2), b = p.charAt(i - 1), d = c;
                if ((b == a + 1 && d == b + 1) || (b == a - 1 && d == b - 1)) sequences++;
            }
        }

        int pool = 0;
        if (lower) pool += 26;
        if (upper) pool += 26;
        if (digit) pool += 10;
        if (symbol) pool += 33;
        if (space) pool += 1;
        double entropy = pool == 0 ? 0 : p.length() * (Math.log(pool) / Math.log(2));

        String normalized = p.toLowerCase(Locale.US).replaceAll("[^a-z0-9]", "");
        boolean common = COMMON.contains(p.toLowerCase(Locale.US)) || COMMON.contains(normalized);
        boolean allDigits = digit && !lower && !upper && !symbol;
        boolean yearLike = p.matches(".*(19|20)\\d\\d.*");
        boolean phoneLike = p.replaceAll("[^0-9]", "").length() >= 10 && allDigits;

        int score = (int) Math.round(Math.min(100, entropy * 1.15));
        if (p.length() < 8) score = Math.min(score, 20);
        else if (p.length() < 12) score = Math.min(score, 55);
        else if (p.length() < 16) score = Math.min(score, 82);
        if (common) score = Math.min(score, 8);
        if (allDigits) score = Math.min(score, p.length() >= 16 ? 62 : 42);
        if (unique.size() <= 4 && p.length() >= 8) score -= 18;
        score -= Math.min(18, repeats * 3);
        score -= Math.min(18, sequences * 4);
        if (yearLike) score -= 8;
        if (phoneLike) score -= 16;
        score = Math.max(0, Math.min(100, score));

        if (common) advice.add(arabic ? "هذه كلمة شائعة جدًا ويجب تغييرها فورًا."
                : "This is a very common password and should be changed immediately.");
        if (p.length() < 12) advice.add(arabic ? "اجعلها 16 حرفًا على الأقل؛ عبارة طويلة سهلة التذكر أفضل من كلمة قصيرة معقدة."
                : "Use at least 16 characters; a long memorable phrase beats a short complex word.");
        if (allDigits) advice.add(arabic ? "الأرقام فقط سهلة التخمين، خصوصًا أرقام الهواتف والتواريخ."
                : "Digits alone are easier to guess, especially phone numbers and dates.");
        if (sequences > 0) advice.add(arabic ? "تجنب التسلسلات مثل 1234 أو abcd."
                : "Avoid sequences such as 1234 or abcd.");
        if (repeats > 2) advice.add(arabic ? "قلل تكرار الحرف نفسه."
                : "Reduce repeated characters.");
        if (!(lower && upper && digit)) advice.add(arabic ? "امزج حروفًا كبيرة وصغيرة وأرقامًا، وأضف رمزًا إن أمكن."
                : "Mix upper-case, lower-case and digits, and add a symbol if possible.");
        if (advice.isEmpty()) advice.add(arabic ? "قوية. لا تستخدمها في حسابات أخرى، واحفظها في مدير كلمات مرور."
                : "Strong. Do not reuse it elsewhere, and store it in a password manager.");

        return new Result(score, entropy, advice);
    }

    public static String label(int score, boolean arabic) {
        if (score >= 85) return arabic ? "قوية جدًا" : "Very strong";
        if (score >= 70) return arabic ? "قوية" : "Strong";
        if (score >= 50) return arabic ? "متوسطة" : "Moderate";
        if (score >= 30) return arabic ? "ضعيفة" : "Weak";
        return arabic ? "خطرة" : "Dangerous";
    }
}
