package com.dreamscape.wifiauditor;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.pdf.PdfDocument;
import android.location.LocationManager;
import android.net.ConnectivityManager;
import android.net.DhcpInfo;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.Uri;
import android.net.wifi.WifiInfo;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.Settings;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import java.io.File;
import java.io.BufferedReader;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.security.SecureRandom;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.json.JSONObject;
import java.util.Locale;
import java.util.Map;

import org.json.JSONObject;

/**
 * WiFi Auditor Pro — defensive, offline Wi-Fi configuration auditing.
 * It never connects to a network, guesses credentials, captures handshakes,
 * or transmits scan/password data.
 */
public class MainActivity extends Activity {
    private static final int REQ_PERMISSION = 42;
    private static int BG = Color.rgb(7, 17, 28);
    private static int PANEL = Color.rgb(13, 30, 46);
    private static int PANEL_2 = Color.rgb(18, 42, 63);
    private static int TEXT = Color.rgb(240, 248, 255);
    private static int MUTED = Color.rgb(169, 194, 214);
    private static int ACCENT = Color.rgb(0, 229, 190);
    private static int BLUE = Color.rgb(64, 169, 255);
    private static int WARN = Color.rgb(255, 193, 7);
    private static int DANGER = Color.rgb(255, 92, 92);
    private static int GOOD = Color.rgb(46, 213, 115);
    private static int GOLD = Color.rgb(212, 175, 55);

    private SharedPreferences prefs;
    private boolean arabic;
    private WifiManager wifiManager;
    private LinearLayout content;
    private TextView statusView;
    private LinearLayout summaryBox;
    private LinearLayout resultsBox;
    private EditText searchBox;
    private int currentTab = 0;
    private int currentFilter = 0; // all, risks, 2.4, 5/6
    private boolean scanning;
    private String searchQuery = "";
    private ScrollView mainScroll;
    private int savedScrollY;
    private String pendingAnchor;
    private String lastScanLabel = "";
    private long lastScanAttemptAt;
    private int scanToken;
    private int sortMode;
    private boolean lightTheme;
    private boolean proMode;
    private boolean homeExpanded;
    private boolean analyzeExpanded;
    private Bitmap lastQrBitmap;
    private String pendingSurveyLocation;
    private final List<ScanResult> results = new ArrayList<>();
    private NetworkRecon.Result reconResult;
    private AuditChecks.DnsResult dnsResult;
    private AuditChecks.DnsResult dnsNxResult;
    private AuditChecks.HttpResult httpResult;
    private AuditChecks.TlsResult tlsResult;
    private String reconDeviceChanges = "";
    private NetworkRecon.Scanner reconScanner;
    private boolean reconRunning;
    private String reconStatus = "";
    private TextView reconStatusView;
    private final Handler handler = new Handler(Looper.getMainLooper());

    private final BroadcastReceiver scanReceiver = new BroadcastReceiver() {
        @Override public void onReceive(Context context, Intent intent) {
            if (WifiManager.SCAN_RESULTS_AVAILABLE_ACTION.equals(intent.getAction())) {
                scanning = false;
                boolean ok = intent.getBooleanExtra(WifiManager.EXTRA_RESULTS_UPDATED, true);
                loadResults(ok
                        ? t("اكتمل الفحص.", "Scan complete.")
                        : t("أندرويد حدّ من الفحص؛ أعرض أحدث نتائج محفوظة.", "Android throttled the scan; showing the latest cached results."));
                if (pendingSurveyLocation != null) {
                    recordSurvey(pendingSurveyLocation);
                    pendingSurveyLocation = null;
                    if (currentTab == 2) showTab(2);
                }
            }
        }
    };

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences("wifi_auditor_pro", MODE_PRIVATE);
        installLocalErrorLog();
        lightTheme = prefs.getBoolean("light_theme", false);
        proMode = prefs.getBoolean("pro_mode", false);
        sortMode = prefs.getInt("sort_mode", 0);
        applyPalette();
        if (prefs.contains("arabic")) arabic = prefs.getBoolean("arabic", true);
        else arabic = "ar".equals(Locale.getDefault().getLanguage());
        if (savedInstanceState != null) {
            currentTab = savedInstanceState.getInt("tab", 0);
            currentFilter = savedInstanceState.getInt("filter", 0);
            searchQuery = savedInstanceState.getString("search", "");
        }
        currentTab = UiModel.clampTab(currentTab);
        if (getIntent() != null) currentTab = UiModel.clampTab(getIntent().getIntExtra("open_tab", currentTab));
        wifiManager = (WifiManager) getApplicationContext().getSystemService(WIFI_SERVICE);
        buildShell();
        registerScanReceiver();
        if (hasPermission()) loadResults(t("أحدث نتائج متاحة. اضغط فحص للتحديث.", "Latest available results. Tap Scan to refresh."));
        maybeShowOnboarding();
    }


    private static boolean errorLogInstalled;

    /** Local-only crash log (v4.8.0): records a redacted one-line entry on
     *  this device only, then hands off to the previous handler. Nothing
     *  is sent anywhere; the user can view/clear it in More > Privacy. */
    private void installLocalErrorLog() {
        if (errorLogInstalled) return;
        errorLogInstalled = true;
        final Thread.UncaughtExceptionHandler previous =
                Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, error) -> {
            try {
                String updated = DataTrust.appendError(
                        prefs.getString("error_log", ""), System.currentTimeMillis(),
                        thread == null ? "" : thread.getName(),
                        error == null ? "Error" : error.getClass().getName(),
                        error == null ? "" : String.valueOf(error.getMessage()),
                        DataTrust.ERROR_LOG_CAP);
                prefs.edit().putString("error_log", updated).commit();
            } catch (Exception ignored) {
                // Logging must never mask the original crash.
            }
            if (previous != null) previous.uncaughtException(thread, error);
        });
    }

    /** First-run onboarding (v4.6.0): three plain steps, permission
     *  education, and the Simple/Pro choice. Shown once. */
    private void maybeShowOnboarding() {
        if (prefs.getBoolean("onboarding_seen", false)) return;
        prefs.edit().putBoolean("onboarding_seen", true).apply();
        new AlertDialog.Builder(this)
                .setTitle(t("أهلًا بيك في WiFi Auditor Pro", "Welcome to WiFi Auditor Pro"))
                .setMessage(t("١) اضغط زر «افحص الآن» الكبير.\n٢) هنقولك النتيجة بكلام بسيط وأهم ٣ خطوات.\n٣) التفاصيل المتقدمة موجودة وقت ما تحتاجها، مش في وشك.\n\nأندرويد بيطلب إذن الموقع الدقيق عشان يسمح بقراءة نتائج فحص الواي فاي؛ التطبيق بيقرأها على جهازك بس ومبيبعتش حاجة لأي مكان.",
                        "1) Tap the big \u201cScan now\u201d button.\n2) We explain the result in plain words with the top 3 steps.\n3) Advanced detail is there when you want it, not in your face.\n\nAndroid asks for precise-location permission to allow reading Wi-Fi scan results; the app reads them only on your device and sends nothing anywhere."))
                .setPositiveButton(t("ابدأ بالوضع البسيط", "Start in Simple mode"), (d, w) -> {
                    proMode = false;
                    prefs.edit().putBoolean("pro_mode", false).apply();
                    buildShell();
                })
                .setNegativeButton(t("أنا محترف: الوضع الاحترافي", "Pro mode"), (d, w) -> {
                    proMode = true;
                    prefs.edit().putBoolean("pro_mode", true).apply();
                    buildShell();
                })
                .show();
    }

    private void goTab(int tab) {
        currentTab = UiModel.clampTab(tab);
        savedScrollY = 0;
        buildShell();
    }

    /** Simple/Pro segmented toggle, reused on Home and More. */
    private LinearLayout modeToggleRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button simple = secondaryButton(t("بسيط", "Simple"));
        Button pro = secondaryButton(t("احترافي", "Pro"));
        if (!proMode) {
            simple.setTextColor(Color.rgb(3, 31, 28));
            simple.setBackground(rounded(ACCENT, 0, 14));
            simple.setTypeface(Typeface.DEFAULT_BOLD);
        } else {
            pro.setTextColor(Color.rgb(3, 31, 28));
            pro.setBackground(rounded(GOLD, 0, 14));
            pro.setTypeface(Typeface.DEFAULT_BOLD);
        }
        simple.setContentDescription(t("الوضع البسيط: نتيجة واضحة وأهم الخطوات بس",
                "Simple mode: a clear verdict and only the top steps")
                + (!proMode ? t("، محدد حاليًا", ", selected") : ""));
        pro.setContentDescription(t("الوضع الاحترافي: كل التفاصيل والأدوات المتقدمة",
                "Pro mode: all detail and advanced tools")
                + (proMode ? t("، محدد حاليًا", ", selected") : ""));
        simple.setOnClickListener(v -> {
            if (!proMode) return;
            proMode = false;
            prefs.edit().putBoolean("pro_mode", false).apply();
            buildShell();
        });
        pro.setOnClickListener(v -> {
            if (proMode) return;
            proMode = true;
            prefs.edit().putBoolean("pro_mode", true).apply();
            buildShell();
        });
        row.addView(simple, new LinearLayout.LayoutParams(0, dp(UiModel.touchTargetDp(48)), 1));
        View gap = new View(this);
        row.addView(gap, new LinearLayout.LayoutParams(dp(8), 1));
        row.addView(pro, new LinearLayout.LayoutParams(0, dp(UiModel.touchTargetDp(48)), 1));
        return row;
    }

    @Override protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putInt("tab", currentTab);
        outState.putInt("filter", currentFilter);
        outState.putString("search", searchQuery);
    }

    @Override protected void onDestroy() {
        try { unregisterReceiver(scanReceiver); } catch (Exception ignored) {}
        handler.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    private void registerScanReceiver() {
        IntentFilter filter = new IntentFilter(WifiManager.SCAN_RESULTS_AVAILABLE_ACTION);
        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(scanReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
        } else {
            registerReceiver(scanReceiver, filter);
        }
    }

    private void applyPalette() {
        if (lightTheme) {
            BG = Color.rgb(244, 248, 251);
            PANEL = Color.WHITE;
            PANEL_2 = Color.rgb(232, 242, 248);
            TEXT = Color.rgb(13, 34, 52);
            MUTED = Color.rgb(72, 96, 116);
            ACCENT = Color.rgb(0, 150, 120);
            BLUE = Color.rgb(20, 110, 200);
            WARN = Color.rgb(180, 110, 0);
            DANGER = Color.rgb(190, 35, 45);
            GOOD = Color.rgb(20, 140, 80);
            GOLD = Color.rgb(140, 100, 0);
        } else {
            BG = Color.rgb(7, 17, 28);
            PANEL = Color.rgb(13, 30, 46);
            PANEL_2 = Color.rgb(18, 42, 63);
            TEXT = Color.rgb(240, 248, 255);
            MUTED = Color.rgb(169, 194, 214);
            ACCENT = Color.rgb(0, 229, 190);
            BLUE = Color.rgb(64, 169, 255);
            WARN = Color.rgb(255, 193, 7);
            DANGER = Color.rgb(255, 92, 92);
            GOOD = Color.rgb(46, 213, 115);
            GOLD = Color.rgb(212, 175, 55);
        }
    }

    private String t(String ar, String en) { return arabic ? ar : en; }
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    private void buildShell() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(BG);
        root.setLayoutDirection(arabic ? View.LAYOUT_DIRECTION_RTL : View.LAYOUT_DIRECTION_LTR);

        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(dp(18), dp(18), dp(18), dp(16));
        GradientDrawable headerBg = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                lightTheme ? new int[]{Color.rgb(225, 250, 244), Color.rgb(225, 240, 255)}
                        : new int[]{Color.rgb(8, 45, 52), Color.rgb(10, 35, 66)});
        headerBg.setCornerRadii(new float[]{0,0,0,0,dp(28),dp(28),dp(28),dp(28)});
        header.setBackground(headerBg);
        header.setElevation(dp(6));

        TextView logo = text("◉", 30, ACCENT, true);
        logo.setGravity(Gravity.CENTER);
        logo.setBackground(rounded(PANEL, ACCENT, 18));
        logo.setContentDescription("WiFi Auditor Pro");
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(56), dp(56));
        logoLp.setMargins(0, 0, dp(12), 0);
        header.addView(logo, logoLp);

        LinearLayout titles = new LinearLayout(this);
        titles.setOrientation(LinearLayout.VERTICAL);
        TextView title = text("WiFi Auditor Pro", 24, TEXT, true);
        TextView subtitle = text(t("أمان دفاعي • دون اتصال • v4.7.0 • ",
                "Defensive security • Offline • v4.7.0 • ")
                + (proMode ? t("احترافي", "Pro") : t("بسيط", "Simple")), 12, MUTED, false);
        titles.addView(title);
        titles.addView(subtitle);
        header.addView(titles, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));

        Button theme = smallButton(lightTheme ? "🌙" : "☀");
        theme.setContentDescription(lightTheme
                ? t("التبديل إلى الوضع الداكن", "Switch to dark theme")
                : t("التبديل إلى الوضع الفاتح", "Switch to light theme"));
        theme.setOnClickListener(v -> {
            if (mainScroll != null) savedScrollY = mainScroll.getScrollY();
            lightTheme = !lightTheme;
            prefs.edit().putBoolean("light_theme", lightTheme).apply();
            applyPalette();
            buildShell();
        });
        header.addView(theme);
        View headerGap = new View(this);
        header.addView(headerGap, new LinearLayout.LayoutParams(dp(8), 1));
        Button language = smallButton(arabic ? "EN" : "عربي");
        language.setContentDescription(arabic ? "Switch to English" : "التبديل إلى العربية");
        language.setOnClickListener(v -> {
            if (mainScroll != null) savedScrollY = mainScroll.getScrollY();
            arabic = !arabic;
            prefs.edit().putBoolean("arabic", arabic).apply();
            buildShell();
            showTab(currentTab);
            if (currentTab == 0 && hasPermission()) loadResults(t("تم تغيير اللغة.", "Language changed."));
        });
        header.addView(language);
        root.addView(header);

        ScrollView scroll = new ScrollView(this);
        mainScroll = scroll;
        scroll.setFillViewport(true);
        content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int sidePadding = getResources().getConfiguration().screenWidthDp >= 600 ? 48 : 16;
        content.setPadding(dp(sidePadding), dp(14), dp(sidePadding), dp(28));
        scroll.addView(content, new ScrollView.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        root.addView(scroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));

        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setPadding(dp(8), dp(8), dp(8), dp(10));
        nav.setBackground(rounded(PANEL, lightTheme ? Color.rgb(205, 222, 235) : Color.rgb(31, 67, 94), 24));
        nav.setElevation(dp(10));
        LinearLayout.LayoutParams navLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        navLp.setMargins(dp(12), dp(4), dp(12), dp(12));
        nav.setLayoutParams(navLp);
        String[] labels = {
                "⌂\n" + t("الرئيسية", "Home"), "▦\n" + t("الأجهزة", "Devices"),
                "▥\n" + t("التحليل", "Analyze"), "⚒\n" + t("الأدوات", "Tools"),
                "☰\n" + t("المزيد", "More")
        };
        int selectedNav = UiModel.navIndexForTab(currentTab);
        for (int i = 0; i < labels.length; i++) {
            final int tab = UiModel.tabForNav(i);
            Button b = navButton(labels[i], i == selectedNav);
            b.setContentDescription(labels[i] + (i == selectedNav
                    ? t("، محدد حاليًا", ", selected") : ""));
            b.setOnClickListener(v -> {
                v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                savedScrollY = 0;
                currentTab = tab;
                buildShell();
            });
            nav.addView(b, new LinearLayout.LayoutParams(0, dp(64), 1));
        }
        root.addView(nav);
        setContentView(root);
        showTab(currentTab);
        if (pendingAnchor != null) {
            final String anchor = pendingAnchor;
            pendingAnchor = null;
            scroll.post(() -> {
                View target = content.findViewWithTag(anchor);
                if (target != null) scroll.smoothScrollTo(0, Math.max(0, target.getTop() - dp(8)));
            });
        } else if (savedScrollY > 0) {
            final int y = savedScrollY;
            scroll.post(() -> scroll.scrollTo(0, y));
        }
    }

    private View tagged(View v, String anchor) { v.setTag(anchor); return v; }

    private void openScreen(ScreenDirectory.Screen screen) {
        if (screen.tab == UiModel.TAB_ANALYZE) analyzeExpanded = true;
        if (screen.tab == UiModel.TAB_HOME) homeExpanded = true;
        currentTab = screen.tab;
        savedScrollY = 0;
        pendingAnchor = screen.anchor;
        buildShell();
        Toast.makeText(this, screen.title(arabic), Toast.LENGTH_SHORT).show();
    }

    private LinearLayout screensHubCard() {
        LinearLayout c = card();
        c.addView(text(t("الشاشات الاحترافية", "Professional screens"), 18, TEXT, true));
        c.addView(text(t("كل شاشة تفتح القسم الفعلي بأدواته — لا توجد أزرار زخرفية.",
                "Every screen opens its real working section — no decorative controls."), 13, MUTED, false));
        addSpace(c, 8);
        List<ScreenDirectory.Screen> screens = ScreenDirectory.SCREENS;
        for (int i = 0; i < screens.size(); i += 2) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int j = i; j < Math.min(i + 2, screens.size()); j++) {
                final ScreenDirectory.Screen screen = screens.get(j);
                Button b = secondaryButton(screen.title(arabic));
                b.setContentDescription(screen.title(arabic));
                b.setOnClickListener(v -> openScreen(screen));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(50), 1);
                if (j == i) lp.setMargins(0, 0, dp(6), dp(6)); else lp.setMargins(dp(6), 0, 0, dp(6));
                row.addView(b, lp);
            }
            c.addView(row);
        }
        return c;
    }

    private void showTab(int tab) {
        if (tab == 3) getWindow().addFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        else getWindow().clearFlags(android.view.WindowManager.LayoutParams.FLAG_SECURE);
        content.removeAllViews();
        if (tab == UiModel.TAB_HOME) showScanTab();
        else if (tab == UiModel.TAB_ANALYZE) showAnalyzeTab();
        else if (tab == UiModel.TAB_SURVEY) showSurveyTab();
        else if (tab == UiModel.TAB_PASSWORD) showPasswordTab();
        else if (tab == UiModel.TAB_DEVICES) showDevicesTab();
        else if (tab == UiModel.TAB_TOOLS) showToolsTab();
        else if (tab == UiModel.TAB_MORE) showMoreTab();
        else showHardenTab();
        content.setAlpha(0f);
        content.setTranslationY(dp(14));
        content.animate().alpha(1f).translationY(0f).setDuration(220).start();
    }

    private TextView text(String value, int sp, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(value);
        v.setTextSize(sp);
        v.setTextColor(color);
        v.setLineSpacing(0, 1.18f);
        if (bold) v.setTypeface(Typeface.DEFAULT_BOLD);
        return v;
    }

    private GradientDrawable rounded(int fill, int stroke, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (stroke != 0) d.setStroke(dp(1), stroke);
        return d;
    }

    private LinearLayout card() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        c.setPadding(dp(18), dp(16), dp(18), dp(16));
        c.setBackground(rounded(PANEL,
                lightTheme ? Color.rgb(205, 222, 235) : Color.rgb(31, 67, 94), 22));
        c.setElevation(dp(3));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, dp(14));
        c.setLayoutParams(lp);
        return c;
    }

    private Button primaryButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(16);
        b.setTextColor(Color.rgb(3, 31, 28));
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setAllCaps(false);
        GradientDrawable primaryBg = new GradientDrawable(
                GradientDrawable.Orientation.LEFT_RIGHT,
                new int[]{ACCENT, BLUE});
        primaryBg.setCornerRadius(dp(18));
        b.setBackground(primaryBg);
        b.setElevation(dp(4));
        b.setMinHeight(dp(54));
        return b;
    }

    private Button secondaryButton(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(14);
        b.setTextColor(TEXT);
        b.setAllCaps(false);
        b.setBackground(rounded(PANEL_2,
                lightTheme ? Color.rgb(190, 212, 228) : Color.rgb(45, 91, 122), 16));
        b.setMinHeight(dp(48));
        return b;
    }

    private Button smallButton(String label) {
        Button b = secondaryButton(label);
        b.setMinWidth(dp(64));
        b.setMinHeight(dp(48));
        return b;
    }

    private Button navButton(String label, boolean selected) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(12);
        b.setLineSpacing(0, 1.05f);
        b.setAllCaps(false);
        b.setTextColor(selected ? Color.rgb(3, 31, 28) : MUTED);
        b.setTypeface(selected ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT);
        if (selected) {
            GradientDrawable selectedBg = new GradientDrawable(
                    GradientDrawable.Orientation.LEFT_RIGHT, new int[]{ACCENT, BLUE});
            selectedBg.setCornerRadius(dp(18));
            b.setBackground(selectedBg);
            b.setElevation(dp(3));
        } else {
            b.setBackground(rounded(Color.TRANSPARENT, 0, 18));
        }
        return b;
    }

    private void addSpace(LinearLayout parent, int heightDp) {
        View v = new View(this);
        parent.addView(v, new LinearLayout.LayoutParams(1, dp(heightDp)));
    }

    private boolean hasPermission() {
        // WifiManager.startScan/getScanResults require fine location when targeting Android 10+.
        return checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED;
    }

    private void openAppSettings() {
        try {
            Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
            intent.setData(android.net.Uri.parse("package:" + getPackageName()));
            startActivity(intent);
        } catch (Exception ignored) {}
    }

    private void requestScanPermission() {
        if (!prefs.getBoolean("permission_explained", false)) {
            prefs.edit().putBoolean("permission_explained", true).apply();
            new AlertDialog.Builder(this)
                    .setTitle(t("لماذا يطلب أندرويد الإذن؟", "Why does Android ask for permission?"))
                    .setMessage(t("أندرويد يربط نتائج فحص الواي فاي بإذن الموقع الدقيق لأن أسماء الشبكات قد تكشف موقعًا تقريبيًا. يقرأ التطبيق النتائج محليًا فقط ولا يرسلها لأي مكان.",
                            "Android ties Wi-Fi scan results to precise-location permission because network names can reveal an approximate location. This app reads results locally only and sends them nowhere."))
                    .setPositiveButton(t("متابعة", "Continue"), (d, w) -> requestScanPermission())
                    .setNegativeButton(t("إلغاء", "Cancel"), null)
                    .show();
            return;
        }
        requestPermissions(new String[]{Manifest.permission.ACCESS_FINE_LOCATION}, REQ_PERMISSION);
    }

    @Override public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_PERMISSION) {
            if (hasPermission()) startScan();
            else setStatus(t("يلزم إذن الموقع الدقيق لقراءة نتائج فحص الواي فاي في أندرويد؛ التطبيق لا يتتبع موقعك ولا يرسله.",
                    "Precise-location permission is required by Android for Wi-Fi scan results; the app does not track or transmit your location."));
        }
    }

    private void setStatus(String value) {
        if (statusView != null) statusView.setText(value);
    }

    /** Home (v4.6.0 redesign): one primary action, plain-language
     *  verdict, top 3 actions. The full network list is progressive
     *  disclosure — expanded by default only in Pro mode. */
    private void showScanTab() {
        LinearLayout hero = card();
        hero.addView(text(t("شبكتك في لمحة واحدة", "Your network at a glance"), 22, TEXT, true));
        addSpace(hero, 4);
        hero.addView(text(t("اضغط فحص، وهنقولك النتيجة بكلام بسيط وأهم الخطوات.",
                "Tap scan and we explain the result in plain words, with the top steps."), 14, MUTED, false));
        addSpace(hero, 12);
        Button scan = primaryButton(t("افحص الآن", "Scan now"));
        scan.setTextSize(18);
        scan.setContentDescription(t("افحص الشبكات الظاهرة الآن", "Scan the visible networks now"));
        scan.setOnClickListener(v -> {
            if (!hasPermission()) requestScanPermission();
            else startScan();
        });
        hero.addView(scan, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(64))));
        addSpace(hero, 8);
        statusView = text(hasPermission()
                ? t("جاهز للفحص.", "Ready to scan.")
                : t("اضغط فحص واسمح بالإذن اللي أندرويد هيطلبه.", "Tap Scan and grant the permission Android requests."), 13, MUTED, false);
        statusView.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        hero.addView(statusView);
        addSpace(hero, 10);
        hero.addView(modeToggleRow());
        if (!hasPermission()) {
            addSpace(hero, 8);
            Button appSettings = secondaryButton(t("إعدادات التطبيق والأذونات", "App settings and permissions"));
            appSettings.setOnClickListener(v -> openAppSettings());
            hero.addView(appSettings, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(48))));
        }
        content.addView(tagged(hero, "wireless"));

        summaryBox = new LinearLayout(this);
        summaryBox.setOrientation(LinearLayout.VERTICAL);
        content.addView(summaryBox);

        LinearLayout quick = new LinearLayout(this);
        quick.setOrientation(LinearLayout.HORIZONTAL);
        Button devices = secondaryButton(t("الأجهزة المتصلة", "Connected devices"));
        devices.setOnClickListener(v -> goTab(UiModel.TAB_DEVICES));
        Button analyze = secondaryButton(t("تحليل القنوات", "Channel analysis"));
        analyze.setOnClickListener(v -> goTab(UiModel.TAB_ANALYZE));
        quick.addView(devices, new LinearLayout.LayoutParams(0, dp(UiModel.touchTargetDp(54)), 1));
        View quickGap = new View(this);
        quick.addView(quickGap, new LinearLayout.LayoutParams(dp(8), 1));
        quick.addView(analyze, new LinearLayout.LayoutParams(0, dp(UiModel.touchTargetDp(54)), 1));
        content.addView(quick);
        addSpace(content, 12);

        boolean details = UiModel.detailsVisible(proMode, homeExpanded);
        Button toggle = secondaryButton(details
                ? t("إخفاء قائمة الشبكات", "Hide the network list")
                : t("عرض كل الشبكات والتفاصيل", "Show all networks and details")
                        + (results.isEmpty() ? "" : " (" + results.size() + ")"));
        toggle.setContentDescription(toggle.getText());
        toggle.setOnClickListener(v -> {
            homeExpanded = !details;
            showTab(UiModel.TAB_HOME);
        });
        content.addView(toggle, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        addSpace(content, 12);

        LinearLayout detailsBox = new LinearLayout(this);
        detailsBox.setOrientation(LinearLayout.VERTICAL);
        detailsBox.setVisibility(details ? View.VISIBLE : View.GONE);
        content.addView(detailsBox);

        searchBox = new EditText(this);
        searchBox.setHint(t("ابحث باسم الشبكة أو الشركة أو BSSID", "Search SSID, vendor or BSSID"));
        searchBox.setTextColor(TEXT);
        searchBox.setHintTextColor(MUTED);
        searchBox.setSingleLine(true);
        searchBox.setText(searchQuery);
        searchBox.setSelection(searchBox.length());
        searchBox.setPadding(dp(14), dp(10), dp(14), dp(10));
        searchBox.setBackground(rounded(PANEL, Color.rgb(31, 67, 94), 14));
        searchBox.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            public void onTextChanged(CharSequence s, int a, int b, int c) {
                searchQuery = s.toString();
                renderResults();
            }
            public void afterTextChanged(Editable s) {}
        });
        detailsBox.addView(searchBox, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(52)));
        addSpace(detailsBox, 10);

        HorizontalScrollView h = new HorizontalScrollView(this);
        h.setHorizontalScrollBarEnabled(false);
        LinearLayout chips = new LinearLayout(this);
        chips.setOrientation(LinearLayout.HORIZONTAL);
        String[] filters = {t("الكل", "All"), t("المخاطر", "Risks"), "2.4 GHz", "5/6 GHz"};
        for (int i = 0; i < filters.length; i++) {
            final int f = i;
            Button chip = secondaryButton(filters[i]);
            if (f == currentFilter) {
                chip.setTextColor(Color.rgb(3, 31, 28));
                chip.setBackground(rounded(ACCENT, 0, 12));
                chip.setTypeface(Typeface.DEFAULT_BOLD);
            }
            chip.setContentDescription(filters[i] + (f == currentFilter
                    ? t("، محدد حاليًا", ", selected") : ""));
            chip.setOnClickListener(v -> { currentFilter = f; showTab(0); });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
            lp.setMargins(0, 0, dp(8), 0);
            chips.addView(chip, lp);
        }
        String[] sortLabels = {
                t("الفرز: الإشارة", "Sort: Signal"),
                t("الفرز: الأمان", "Sort: Security"),
                t("الفرز: القناة", "Sort: Channel"),
                t("الفرز: الاسم", "Sort: Name")};
        Button sort = secondaryButton(sortLabels[Math.max(0, Math.min(3, sortMode))]);
        sort.setOnClickListener(v -> {
            sortMode = (sortMode + 1) % 4;
            prefs.edit().putInt("sort_mode", sortMode).apply();
            showTab(0);
        });
        LinearLayout.LayoutParams sortLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, dp(48));
        sortLp.setMargins(0, 0, dp(8), 0);
        chips.addView(sort, sortLp);
        h.addView(chips);
        detailsBox.addView(h);
        addSpace(detailsBox, 12);

        resultsBox = new LinearLayout(this);
        resultsBox.setOrientation(LinearLayout.VERTICAL);
        detailsBox.addView(resultsBox);
        renderSummary();
        renderResults();
    }

    private void startScan() {
        if (content != null) content.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
        if (wifiManager == null) {
            setStatus(t("الواي فاي غير متاح على هذا الجهاز.", "Wi-Fi is not available on this device."));
            return;
        }
        if (!wifiManager.isWifiEnabled()) {
            setStatus(t("الواي فاي مغلق. فعّله ثم أعد الفحص.", "Wi-Fi is off. Turn it on, then scan again."));
            try { startActivity(new Intent(Settings.Panel.ACTION_WIFI)); }
            catch (Exception e) {
                try { startActivity(new Intent(Settings.ACTION_WIFI_SETTINGS)); } catch (Exception ignored) {}
            }
            return;
        }
        if (Build.VERSION.SDK_INT >= 28) {
            LocationManager lm = (LocationManager) getSystemService(LOCATION_SERVICE);
            boolean locationOn = lm != null && (lm.isProviderEnabled(LocationManager.GPS_PROVIDER)
                    || lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER));
            if (!locationOn) {
                setStatus(t("يجب تشغيل خدمات الموقع لظهور نتائج فحص الواي فاي في أندرويد.",
                        "Location services must be on for Wi-Fi scan results on Android."));
                try { startActivity(new Intent(Settings.ACTION_LOCATION_SOURCE_SETTINGS)); } catch (Exception ignored) {}
                return;
            }
        }
        long now = SystemClock.elapsedRealtime();
        if (scanning) {
            setStatus(t("الفحص جارٍ بالفعل.", "A scan is already in progress."));
            return;
        }
        if (lastScanAttemptAt > 0 && now - lastScanAttemptAt < 15000) {
            long wait = (15000 - (now - lastScanAttemptAt) + 999) / 1000;
            setStatus(t("انتظر ", "Wait ") + wait + t(" ثانية قبل فحص جديد؛ أندرويد يحدّ تكرار الفحص.",
                    " seconds before scanning again; Android throttles repeated scans."));
            loadResults(t("أعرض أحدث نتائج متاحة.", "Showing the latest available results."));
            return;
        }
        lastScanAttemptAt = now;
        final int token = ++scanToken;
        scanning = true;
        setStatus(t("جارٍ الفحص… قد يحدّ أندرويد عدد مرات الفحص المتتالية.",
                "Scanning… Android may throttle repeated scans."));
        boolean started = false;
        try { started = wifiManager.startScan(); } catch (Exception ignored) {}
        if (!started) {
            scanning = false;
            loadResults(t("أندرويد حدّ من بدء فحص جديد؛ أعرض أحدث نتائج محفوظة.",
                    "Android throttled a new scan; showing the latest cached results."));
        } else {
            handler.postDelayed(() -> {
                if (scanning && token == scanToken) {
                    scanning = false;
                    loadResults(t("انتهت مهلة الانتظار؛ أعرض أحدث نتائج متاحة.",
                            "Scan timed out; showing the latest available results."));
                }
            }, 12000);
        }
    }

    private void loadResults(String message) {
        if (wifiManager != null && hasPermission()) {
            try {
                List<ScanResult> found = wifiManager.getScanResults();
                if (found != null) {
                    results.clear();
                    results.addAll(found);
                }
            } catch (SecurityException e) {
                message = t("الإذن غير متاح لقراءة نتائج جديدة؛ أبقيت النتائج السابقة.",
                        "Permission is not available for new results; keeping the previous results.");
            }
        }
        Collections.sort(results, new Comparator<ScanResult>() {
            @Override public int compare(ScanResult a, ScanResult b) {
                return Integer.compare(b.level, a.level);
            }
        });
        lastScanLabel = new SimpleDateFormat("HH:mm:ss", Locale.getDefault()).format(new Date());
        long newestAgeSec = -1;
        for (ScanResult r : results) {
            long age = Math.max(0, (SystemClock.elapsedRealtime() - r.timestamp / 1000L) / 1000L);
            if (newestAgeSec < 0 || age < newestAgeSec) newestAgeSec = age;
        }
        setStatus(message + " " + t("عدد الشبكات:", "Networks:") + " " + results.size()
                + " • " + t("قُرئت", "Read") + " " + lastScanLabel
                + (newestAgeSec >= 0 ? " • " + t("عمر أحدث نتيجة", "Newest result age") + " " + newestAgeSec + "s" : ""));
        renderSummary();
        renderResults();
    }

    private String ssid(ScanResult r) {
        if (r.SSID == null || r.SSID.trim().isEmpty()) return t("شبكة مخفية", "Hidden network");
        return r.SSID;
    }

    private int scoreColor(int score) {
        if (score >= 75) return GOOD;
        if (score >= 55) return WARN;
        return DANGER;
    }

    /** Plain-language verdict + top 3 actions (v4.6.0). Export and
     *  snapshot controls are Pro-mode detail, not first-screen clutter. */
    private void renderSummary() {
        if (summaryBox == null) return;
        summaryBox.removeAllViews();
        if (results.isEmpty()) {
            LinearLayout empty = card();
            TextView emptyIcon = text("◉", 40, ACCENT, true);
            emptyIcon.setGravity(Gravity.CENTER);
            empty.addView(emptyIcon);
            TextView emptyTitle = text(UiModel.verdictText(UiModel.Verdict.NO_DATA, arabic), 19, TEXT, true);
            emptyTitle.setGravity(Gravity.CENTER);
            empty.addView(emptyTitle);
            TextView emptyHint = text(UiModel.verdictHint(UiModel.Verdict.NO_DATA, arabic), 14, MUTED, false);
            emptyHint.setGravity(Gravity.CENTER);
            empty.addView(emptyHint);
            summaryBox.addView(empty);
            return;
        }
        int totalScore = 0, risky = 0, open = 0, wps = 0;
        for (ScanResult r : results) {
            AuditEngine.Result a = AuditEngine.analyze(r.capabilities);
            totalScore += a.score;
            if (a.risky()) risky++;
            if (a.open) open++;
            if (a.wps) wps++;
        }
        int avg = Math.round((float) totalScore / results.size());
        int suspicious = AdvancedAudit.suspiciousCount(networkInfos());
        ScanResult connected = connectedResult();
        int connectedScore = -1;
        int connectedLevel = 0;
        if (connected != null) {
            connectedScore = AuditEngine.analyze(connected.capabilities).score;
            connectedLevel = connected.level;
        }
        UiModel.Verdict verdict = UiModel.verdict(
                results.size(), avg, risky, suspicious, connectedScore);
        int verdictColor = verdict == UiModel.Verdict.GOOD ? GOOD
                : verdict == UiModel.Verdict.RISK ? DANGER : GOLD;

        LinearLayout c = card();
        GradientDrawable heroBg = new GradientDrawable(
                GradientDrawable.Orientation.TL_BR,
                lightTheme ? new int[]{Color.rgb(232, 250, 246), Color.rgb(232, 242, 255)}
                        : new int[]{Color.rgb(11, 48, 58), Color.rgb(13, 38, 70)});
        heroBg.setCornerRadius(dp(22));
        heroBg.setStroke(dp(1), lightTheme ? Color.rgb(190, 220, 232) : Color.rgb(35, 82, 108));
        c.setBackground(heroBg);
        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.HORIZONTAL);
        hero.setGravity(Gravity.CENTER_VERTICAL);
        hero.addView(new ScoreRingView(this, avg, scoreColor(avg), PANEL_2, TEXT,
                t("متوسط أمان البيئة", "Average environment security") + " " + avg + "/100"));
        LinearLayout heroText = new LinearLayout(this);
        heroText.setOrientation(LinearLayout.VERTICAL);
        heroText.setPadding(dp(14), 0, dp(14), 0);
        TextView verdictView = text(UiModel.verdictText(verdict, arabic), 20, verdictColor, true);
        verdictView.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        heroText.addView(verdictView);
        heroText.addView(text(UiModel.verdictHint(verdict, arabic), 14, MUTED, false));
        heroText.addView(text(results.size() + " " + t("شبكة ظاهرة", "visible networks")
                + (risky > 0 ? " • " + risky + " " + t("تحتاج انتباهًا", "need attention") : ""), 13, MUTED, false));
        if (connected != null) {
            AuditEngine.Result ca = AuditEngine.analyze(connected.capabilities);
            heroText.addView(text(t("شبكتك الحالية", "Your current network") + ": " + ssid(connected)
                    + " • " + ca.security + " • " + ca.score + "/100", 14, scoreColor(ca.score), true));
        }
        hero.addView(heroText, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        c.addView(hero);

        addSpace(c, 12);
        c.addView(text(t("أهم الخطوات", "Top steps"), 16, GOLD, true));
        Map<Integer, Double> load = channelLoad24();
        double bestLoad = load.containsKey(best24Channel()) ? load.get(best24Channel()) : 0;
        double worstLoad = 0;
        for (double v : load.values()) worstLoad = Math.max(worstLoad, v);
        boolean crowded = worstLoad > 0 && bestLoad < worstLoad * 0.6;
        List<String> actions = UiModel.topActions(results.size(), risky, open, wps,
                suspicious, connectedScore, connectedLevel, crowded);
        for (int i = 0; i < actions.size(); i++) {
            final String code = actions.get(i);
            Button step = secondaryButton((i + 1) + ". "
                    + UiModel.actionText(code, arabic, best24Channel()));
            step.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
            step.setContentDescription(step.getText());
            step.setOnClickListener(v -> openTopAction(code));
            LinearLayout.LayoutParams stepLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            stepLp.setMargins(0, dp(6), 0, 0);
            step.setMinHeight(dp(UiModel.touchTargetDp(54)));
            c.addView(step, stepLp);
        }

        if (!proMode) {
            addSpace(c, 10);
            Button share = secondaryButton(t("مشاركة تقرير مخفي", "Share redacted report"));
            share.setOnClickListener(v -> shareText(buildReport(true)));
            c.addView(share, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
            summaryBox.addView(c);
            return;
        }

        addSpace(c, 10);
        c.addView(text(t("مفتوحة", "Open") + ": " + open + " • WPS: " + wps
                + " • " + t("أفضل قناة", "Best channel") + ": " + best24Channel(), 14, MUTED, false));
        c.addView(text(t("الدرجة تقدير دفاعي من نوع الحماية وTKIP/WPS، ولا تقيس قوة كلمة المرور الفعلية.",
                "The score is a defensive estimate from security mode and TKIP/WPS; it does not measure the actual passphrase strength."), 12, MUTED, false));
        if (suspicious > 0) {
            c.addView(text("⚠ " + t("تنبيه: توجد أسماء شبكات مكررة بحماية مختلفة/نسخة مفتوحة قد تشير إلى نقطة وصول مشبوهة: ",
                    "Warning: duplicate SSIDs with different security/an open clone may indicate a suspicious access point: ")
                    + suspicious, 14, DANGER, true));
        }
        addSpace(c, 10);
        LinearLayout exportRow = new LinearLayout(this);
        exportRow.setOrientation(LinearLayout.HORIZONTAL);
        Button share = secondaryButton(t("مشاركة التقرير", "Share report"));
        share.setOnClickListener(v -> showReportShareOptions());
        Button copy = secondaryButton(t("نسخ التقرير", "Copy report"));
        copy.setOnClickListener(v -> copyText(buildReport(), t("تم نسخ التقرير.", "Report copied.")));
        exportRow.addView(share, new LinearLayout.LayoutParams(0, dp(46), 1));
        View gap = new View(this);
        exportRow.addView(gap, new LinearLayout.LayoutParams(dp(8), 1));
        exportRow.addView(copy, new LinearLayout.LayoutParams(0, dp(46), 1));
        c.addView(exportRow);
        addSpace(c, 8);
        LinearLayout exportRow2 = new LinearLayout(this);
        exportRow2.setOrientation(LinearLayout.HORIZONTAL);
        Button json = secondaryButton("JSON");
        json.setOnClickListener(v -> showExportOptions(true));
        Button csv = secondaryButton("CSV");
        csv.setOnClickListener(v -> showExportOptions(false));
        Button snapshot = secondaryButton(t("حفظ لقطة", "Save snapshot"));
        snapshot.setOnClickListener(v -> saveSnapshot());
        exportRow2.addView(json, new LinearLayout.LayoutParams(0, dp(46), 1));
        View gap2 = new View(this);
        exportRow2.addView(gap2, new LinearLayout.LayoutParams(dp(8), 1));
        exportRow2.addView(csv, new LinearLayout.LayoutParams(0, dp(46), 1));
        View gap3 = new View(this);
        exportRow2.addView(gap3, new LinearLayout.LayoutParams(dp(8), 1));
        exportRow2.addView(snapshot, new LinearLayout.LayoutParams(0, dp(46), 1));
        c.addView(exportRow2);
        addSpace(c, 8);
        Button pdf = secondaryButton(t("مشاركة تقرير PDF مخفي", "Share redacted PDF report"));
        pdf.setOnClickListener(v -> sharePdfReport(true));
        c.addView(pdf);
        summaryBox.addView(c);
    }

    private void openTopAction(String code) {
        if (code == null) return;
        switch (code) {
            case "CHECK_DEVICES":
                goTab(UiModel.TAB_DEVICES);
                break;
            case "CHANGE_CHANNEL":
                goTab(UiModel.TAB_ANALYZE);
                break;
            case "MOVE_ROUTER":
                goTab(UiModel.TAB_SURVEY);
                break;
            case "TEST_PASSWORD":
                goTab(UiModel.TAB_PASSWORD);
                break;
            case "HARDEN_ROUTER":
            case "DISABLE_WPS":
            case "FIX_SECURITY":
                goTab(UiModel.TAB_HARDEN);
                break;
            default:
                homeExpanded = true;
                showTab(UiModel.TAB_HOME);
                break;
        }
    }

    private boolean matchesFilter(ScanResult r) {
        AuditEngine.Result a = AuditEngine.analyze(r.capabilities);
        if (currentFilter == 1 && !a.risky()) return false;
        if (currentFilter == 2 && !(r.frequency >= 2400 && r.frequency < 2500)) return false;
        if (currentFilter == 3 && r.frequency < 4900) return false;
        String q = searchBox == null ? "" : searchBox.getText().toString().trim().toLowerCase(Locale.US);
        if (q.isEmpty()) return true;
        String hay = (ssid(r) + " " + r.BSSID + " " + VendorDb.lookup(r.BSSID) + " " + a.security)
                .toLowerCase(Locale.US);
        return hay.contains(q);
    }

    private void renderResults() {
        if (resultsBox == null) return;
        resultsBox.removeAllViews();
        if (results.isEmpty()) {
            LinearLayout c = card();
            TextView emptyIcon = text("◉", 44, ACCENT, true);
            emptyIcon.setGravity(Gravity.CENTER);
            c.addView(emptyIcon);
            c.addView(text(t("لا توجد نتائج بعد", "No results yet"), 19, TEXT, true));
            c.addView(text(t("فعّل الواي فاي واضغط «فحص الشبكات الآن». إذا كنت داخل مبنى مزدحم قد يستغرق ظهور النتائج ثواني.",
                    "Turn Wi-Fi on and tap “Scan networks now”. Results can take a few seconds in crowded buildings."), 14, MUTED, false));
            resultsBox.addView(c);
            return;
        }
        List<ScanResult> ordered = new ArrayList<>(results);
        Collections.sort(ordered, (a, b) -> {
            if (sortMode == 1) return Integer.compare(
                    AuditEngine.analyze(b.capabilities).score,
                    AuditEngine.analyze(a.capabilities).score);
            if (sortMode == 2) return Integer.compare(
                    AuditEngine.channelFromFrequency(a.frequency),
                    AuditEngine.channelFromFrequency(b.frequency));
            if (sortMode == 3) return ssid(a).compareToIgnoreCase(ssid(b));
            return Integer.compare(b.level, a.level);
        });
        int shown = 0;
        for (ScanResult r : ordered) {
            if (!matchesFilter(r)) continue;
            if (shown >= 200) break;
            shown++;
            resultsBox.addView(networkCard(r));
        }
        if (results.size() > shown && shown >= 200) {
            LinearLayout more = card();
            more.addView(text(t("عرضت أقوى 200 شبكة للحفاظ على الأداء؛ استخدم البحث أو الفلتر لبقية النتائج.",
                    "Showing the strongest 200 networks for performance; use search or filters for the rest."), 13, MUTED, false));
            resultsBox.addView(more);
        }
        if (shown == 0) {
            LinearLayout c = card();
            c.addView(text(t("لا توجد شبكات مطابقة للبحث/الفلتر.", "No networks match the search/filter."), 15, MUTED, false));
            resultsBox.addView(c);
        }
    }

    private LinearLayout networkCard(final ScanResult r) {
        AuditEngine.Result a = AuditEngine.analyze(r.capabilities);
        LinearLayout c = card();
        LinearLayout top = new LinearLayout(this);
        top.setOrientation(LinearLayout.HORIZONTAL);
        top.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout nameBox = new LinearLayout(this);
        nameBox.setOrientation(LinearLayout.VERTICAL);
        TextView name = text(ssid(r), 18, TEXT, true);
        name.setMaxLines(2);
        nameBox.addView(name);
        LinearLayout badgeRow = new LinearLayout(this);
        badgeRow.setOrientation(LinearLayout.HORIZONTAL);
        badgeRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView badge = text(" " + a.security + " ", 12, Color.rgb(3, 31, 28), true);
        badge.setBackground(rounded(scoreColor(a.score), 0, 999));
        badge.setPadding(dp(8), dp(3), dp(8), dp(3));
        badgeRow.addView(badge);
        TextView grade = text("  " + AuditEngine.grade(a.score, arabic)
                + (a.wps ? " • WPS" : ""), 13, scoreColor(a.score), true);
        badgeRow.addView(grade);
        nameBox.addView(badgeRow);
        top.addView(nameBox, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        LinearLayout visual = new LinearLayout(this);
        visual.setOrientation(LinearLayout.VERTICAL);
        visual.setGravity(Gravity.CENTER_HORIZONTAL);
        visual.addView(new SignalBarsView(this, r.level, scoreColor(a.score), PANEL_2,
                t("قوة الإشارة", "Signal strength") + " " + r.level + " dBm"));
        TextView score = text(a.score + "/100", 15, scoreColor(a.score), true);
        score.setGravity(Gravity.CENTER);
        visual.addView(score);
        top.addView(visual);
        c.addView(top);
        int channel = AuditEngine.channelFromFrequency(r.frequency);
        c.addView(text(VendorDb.lookup(r.BSSID) + " • " + r.BSSID, 13, MUTED, false));
        c.addView(text(AuditEngine.band(r.frequency)
                + " • " + t("القناة", "Channel") + " " + (channel < 0 ? "—" : channel)
                + " • " + r.frequency + " MHz • " + widthLabel(r.channelWidth), 13, MUTED, false));
        c.addView(text(t("الإشارة", "Signal") + ": " + r.level + " dBm ("
                + AuditEngine.signalLabel(r.level, arabic) + ")", 13, MUTED, false));
        List<String> recs = AuditEngine.recommendations(a, arabic);
        if (!recs.isEmpty()) {
            addSpace(c, 6);
            c.addView(text(recs.get(0), 13, a.risky() ? WARN : MUTED, false));
        }
        c.setContentDescription(ssid(r) + ", " + a.security + ", "
                + t("الأمان", "security") + " " + a.score + "/100, "
                + t("الإشارة", "signal") + " " + AuditEngine.signalLabel(r.level, arabic)
                + ". " + t("اضغط للتفاصيل، واضغط مطولًا لنسخ BSSID.", "Tap for details, long-press to copy BSSID."));
        c.setOnClickListener(v -> showNetworkDetails(r));
        c.setOnLongClickListener(v -> {
            copyText(r.BSSID, t("تم نسخ BSSID.", "BSSID copied."));
            return true;
        });
        return c;
    }

    private String widthLabel(int width) {
        switch (width) {
            case ScanResult.CHANNEL_WIDTH_40MHZ: return "40 MHz";
            case ScanResult.CHANNEL_WIDTH_80MHZ: return "80 MHz";
            case ScanResult.CHANNEL_WIDTH_160MHZ: return "160 MHz";
            case ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ: return "80+80 MHz";
            case 5: return "320 MHz";
            default: return "20 MHz";
        }
    }

    private void showNetworkDetails(final ScanResult r) {
        AuditEngine.Result a = AuditEngine.analyze(r.capabilities);
        int channel = AuditEngine.channelFromFrequency(r.frequency);
        long ageSec = Math.max(0, (SystemClock.elapsedRealtime() - r.timestamp / 1000L) / 1000L);
        StringBuilder b = new StringBuilder();
        b.append(t("الشركة", "Vendor")).append(": ").append(VendorDb.lookup(r.BSSID)).append("\n");
        b.append("BSSID: ").append(r.BSSID).append("\n");
        b.append(t("الحماية", "Security")).append(": ").append(a.security)
                .append(" (").append(a.score).append("/100 — ")
                .append(AuditEngine.grade(a.score, arabic)).append(")\n");
        b.append(t("النطاق", "Band")).append(": ").append(AuditEngine.band(r.frequency))
                .append(" • ").append(r.frequency).append(" MHz\n");
        b.append(t("القناة", "Channel")).append(": ").append(channel < 0 ? "—" : channel)
                .append(" • ").append(widthLabel(r.channelWidth)).append("\n");
        b.append(t("الإشارة", "Signal")).append(": ").append(r.level).append(" dBm (")
                .append(AuditEngine.signalLabel(r.level, arabic)).append(")\n");
        b.append(t("عمر النتيجة", "Result age")).append(": ").append(ageSec).append("s\n");
        b.append("Capabilities: ").append(r.capabilities == null ? "—" : r.capabilities).append("\n\n");
        b.append(t("التوصيات:", "Recommendations:")).append("\n");
        for (String rec : AuditEngine.recommendations(a, arabic)) b.append("• ").append(rec).append("\n");

        new AlertDialog.Builder(this)
                .setTitle(ssid(r))
                .setMessage(b.toString())
                .setPositiveButton(t("مراقبة آخر إشارة متاحة", "Monitor latest signal"), (d, w) -> monitorNetwork(r))
                .setNeutralButton(t("مشاركة", "Share"), (d, w) -> shareText(ssid(r) + "\n" + b))
                .setNegativeButton(t("إغلاق", "Close"), null)
                .show();
    }

    private Map<Integer, Double> channelLoad24() {
        Map<Integer, Double> load = new HashMap<>();
        int[] channels = {1, 6, 11};
        for (int ch : channels) load.put(ch, 0.0);
        for (ScanResult r : results) {
            if (r.frequency < 2400 || r.frequency >= 2500) continue;
            int ch = AuditEngine.channelFromFrequency(r.frequency);
            if (ch < 1) continue;
            double strength = Math.max(0, r.level + 95);
            for (int target : channels) {
                int distance = Math.abs(ch - target);
                double overlap = Math.max(0, 1.0 - distance / 5.0);
                load.put(target, load.get(target) + strength * overlap);
            }
        }
        return load;
    }

    private int best24Channel() {
        Map<Integer, Double> load = channelLoad24();
        int best = 1;
        double bestLoad = Double.MAX_VALUE;
        for (Map.Entry<Integer, Double> e : load.entrySet()) {
            if (e.getValue() < bestLoad) {
                bestLoad = e.getValue();
                best = e.getKey();
            }
        }
        return best;
    }

    private void showAnalyzeTab() {
        LinearLayout intro = card();
        intro.addView(text(t("تحليل القنوات والازدحام", "Channel and congestion analysis"), 21, TEXT, true));
        intro.addView(text(results.isEmpty()
                ? t("افحص الأول من الرئيسية، وبعدين ارجع هنا.", "Scan first from Home, then come back here.")
                : t("الأرقام تقديرية من قوة إشارات الشبكات المجاورة وتداخل القنوات؛ اختر القناة الأقل ازدحامًا ثم اختبر السرعة في مكانك. القنوات وقدرة الإرسال المسموحة تختلف حسب الدولة، فتحقق من القواعد المحلية وإعداد منطقة الراوتر.",
                    "Values are estimates from neighboring signal strength and channel overlap; choose the least crowded channel, then test speed where you are. Allowed channels and power vary by country—check local rules and router region settings."), 14, MUTED, false));
        content.addView(intro);
        if (!UiModel.detailsVisible(proMode, analyzeExpanded)) {
            // Simple mode: verdict-level analysis only, no wall of cards.
            content.addView(tagged(postureCard(), "dashboard"));
            if (results.isEmpty()) {
                Button goScan = primaryButton(t("روح افحص الأول", "Go scan first"));
                goScan.setOnClickListener(v -> goTab(UiModel.TAB_HOME));
                content.addView(goScan, new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(56))));
                addSpace(content, 12);
            } else {
                content.addView(findingsCard());
                content.addView(tagged(wirelessIntelCard(), "wireless-intel"));
                content.addView(tagged(channelVisualsCard(), "channel-visuals"));
            }
            Button expand = secondaryButton(t("عرض كل أدوات التحليل المتقدمة",
                    "Show all advanced analysis tools"));
            expand.setOnClickListener(v -> { analyzeExpanded = true; showTab(UiModel.TAB_ANALYZE); });
            content.addView(expand, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(54))));
            return;
        }
        if (!proMode) {
            Button collapse = secondaryButton(t("إخفاء الأدوات المتقدمة", "Hide advanced tools"));
            collapse.setOnClickListener(v -> { analyzeExpanded = false; showTab(UiModel.TAB_ANALYZE); });
            content.addView(collapse, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
            addSpace(content, 12);
        }
        content.addView(tagged(postureCard(), "dashboard"));
        content.addView(tagged(pentestWorkflowCard(), "pentest-workflow"));
        content.addView(tagged(knowledgeCard(), "knowledge"));
        content.addView(tagged(adminToolsCard(), "admin-tools"));
        content.addView(tagged(activeTestingCard(), "active-testing"));
        if (results.isEmpty()) {
            content.addView(tagged(historyCard(), "history"));
            return;
        }
        content.addView(findingsCard());
        content.addView(tagged(wirelessIntelCard(), "wireless-intel"));
        content.addView(securityChartCard());
        content.addView(tagged(channelVisualsCard(), "channel-visuals"));

        LinearLayout c24 = card();
        c24.addView(text("2.4 GHz", 18, TEXT, true));
        Map<Integer, Double> load = channelLoad24();
        double max = 1;
        for (double v : load.values()) max = Math.max(max, v);
        int[] channels = {1, 6, 11};
        for (int ch : channels) {
            addLoadBar(c24, t("القناة", "Channel") + " " + ch, load.get(ch) / max,
                    Math.round(load.get(ch)) + (ch == best24Channel() ? "  ★ " + t("الأفضل", "Best") : ""));
        }
        content.addView(c24);

        LinearLayout c5 = card();
        c5.addView(text("5/6 GHz", 18, TEXT, true));
        Map<Integer, Integer> counts = new HashMap<>();
        for (ScanResult r : results) {
            if (r.frequency < 4900) continue;
            int ch = AuditEngine.channelFromFrequency(r.frequency);
            if (ch > 0) counts.put(ch, counts.containsKey(ch) ? counts.get(ch) + 1 : 1);
        }
        if (counts.isEmpty()) {
            c5.addView(text(t("لا توجد شبكات 5/6 GHz ظاهرة.", "No 5/6 GHz networks are visible."), 14, MUTED, false));
        } else {
            List<Map.Entry<Integer, Integer>> entries = new ArrayList<>(counts.entrySet());
            Collections.sort(entries, new Comparator<Map.Entry<Integer, Integer>>() {
                @Override public int compare(Map.Entry<Integer, Integer> a, Map.Entry<Integer, Integer> b) {
                    return Integer.compare(a.getKey(), b.getKey());
                }
            });
            int maxCount = 1;
            for (Map.Entry<Integer, Integer> e : entries) maxCount = Math.max(maxCount, e.getValue());
            for (Map.Entry<Integer, Integer> e : entries) {
                addLoadBar(c5, t("القناة", "Channel") + " " + e.getKey(),
                        (double) e.getValue() / maxCount, String.valueOf(e.getValue()));
            }
        }
        content.addView(c5);

        LinearLayout sec = card();
        sec.addView(text(t("توزيع الحماية", "Security distribution"), 18, TEXT, true));
        Map<String, Integer> dist = new HashMap<>();
        for (ScanResult r : results) {
            String s = AuditEngine.analyze(r.capabilities).security;
            dist.put(s, dist.containsKey(s) ? dist.get(s) + 1 : 1);
        }
        for (Map.Entry<String, Integer> e : dist.entrySet()) {
            sec.addView(text(e.getKey() + ": " + e.getValue(), 14, MUTED, false));
        }
        content.addView(sec);

        LinearLayout dup = card();
        dup.addView(text(t("الشبكات المكررة والمشبوهة", "Duplicate and suspicious SSIDs"), 18, TEXT, true));
        List<AdvancedAudit.DuplicateGroup> groups = AdvancedAudit.duplicateGroups(networkInfos());
        if (groups.isEmpty()) {
            dup.addView(text(t("لا توجد أسماء شبكات مكررة ظاهرة.", "No duplicate SSIDs are visible."), 14, MUTED, false));
        } else {
            for (AdvancedAudit.DuplicateGroup g : groups) {
                String warning = g.suspicious
                        ? t(" — تحذير: حماية مختلفة/نسخة مفتوحة، تحقق من نقطة الوصول قبل الاتصال.",
                            " — Warning: different security/open clone; verify the access point before joining.")
                        : t(" — غالبًا نقاط وصول متعددة لنفس الشبكة.", " — likely multiple access points for one network.");
                dup.addView(text(g.ssid + ": " + g.accessPoints + " AP" + warning,
                        14, g.suspicious ? DANGER : MUTED, g.suspicious));
            }
        }
        content.addView(dup);

        LinearLayout snap = card();
        snap.addView(text(t("مقارنة اللقطات", "Snapshot comparison"), 18, TEXT, true));
        String saved = prefs.getString("snapshot_bssids", "");
        if (saved == null || saved.isEmpty()) {
            snap.addView(text(t("احفظ لقطة من الرئيسية (الوضع الاحترافي)، ثم قارنها بفحص لاحق لمعرفة الشبكات الجديدة والمختفية.",
                    "Save a snapshot from Home (Pro mode), then compare it with a later scan to see new and disappeared networks."), 14, MUTED, false));
        } else {
            int[] diff = AdvancedAudit.snapshotDiff(AdvancedAudit.parseBssids(saved), networkInfos());
            snap.addView(text(t("آخر لقطة", "Last snapshot") + ": "
                    + prefs.getString("snapshot_time", "—") + "\n"
                    + t("جديدة", "New") + ": " + diff[0] + " • "
                    + t("مختفية", "Disappeared") + ": " + diff[1], 14, MUTED, false));
        }
        addSpace(snap, 8);
        Button save = secondaryButton(t("حفظ لقطة الحالية", "Save current snapshot"));
        save.setOnClickListener(v -> saveSnapshot());
        snap.addView(save);
        addSpace(snap, 8);
        Button deleteSnapshot = secondaryButton(t("حذف اللقطة", "Delete snapshot"));
        deleteSnapshot.setOnClickListener(v -> {
            prefs.edit().remove("snapshot_bssids").remove("snapshot_time").apply();
            Toast.makeText(this, t("تم حذف اللقطة.", "Snapshot deleted."), Toast.LENGTH_SHORT).show();
            showTab(1);
        });
        snap.addView(deleteSnapshot);
        snap.addView(text(t("تنبيه: مجموعة BSSID قد تدل على الموقع؛ احذف اللقطة عند عدم الحاجة.",
                "Note: a set of BSSIDs can indicate location; delete the snapshot when it is no longer needed."), 12, WARN, false));
        content.addView(snap);
        content.addView(tagged(historyCard(), "history"));
    }


    private List<String> capabilitiesList() {
        List<String> caps = new ArrayList<>();
        for (ScanResult r : results) caps.add(r.capabilities == null ? "" : r.capabilities);
        return caps;
    }

    private List<FindingEngine.Finding> currentFindings(boolean redact) {
        List<AdvancedAudit.NetworkInfo> infos = networkInfos();
        if (redact) {
            List<AdvancedAudit.NetworkInfo> masked = new ArrayList<>();
            int i = 1;
            for (AdvancedAudit.NetworkInfo n : infos) {
                masked.add(new AdvancedAudit.NetworkInfo("Network-" + i++, "**:**:**:**:**:**",
                        n.vendor, n.security, n.score, n.band, n.channel, n.frequency, n.signal));
            }
            infos = masked;
        }
        List<FindingEngine.Finding> all =
                new ArrayList<>(FindingEngine.analyze(infos, capabilitiesList()));
        if (reconResult != null) {
            all.addAll(NetworkRecon.findingsFor(reconResult.hosts, redact));
            all.addAll(AuditChecks.findingsFor(dnsResult, httpResult, tlsResult, redact));
            KnowledgeBase.annotate(all);
            java.util.Collections.sort(all, (a, b) -> a.severity.ordinal() - b.severity.ordinal());
        }
        return all;
    }

    private int severityColor(FindingEngine.Severity severity) {
        switch (severity) {
            case CRITICAL: return DANGER;
            case HIGH: return Color.rgb(255, 128, 64);
            case MEDIUM: return WARN;
            default: return GOOD;
        }
    }

    private LinearLayout findingsCard() {
        List<FindingEngine.Finding> findings = currentFindings(false);
        int[] counts = FindingEngine.severityCounts(findings);
        LinearLayout c = card();
        c.addView(text(t("الذكاء المتقدم — النتائج حسب الخطورة", "Advanced Intelligence — findings by severity"), 19, TEXT, true));
        c.addView(text(t("حرجة", "Critical") + ": " + counts[0]
                + " • " + t("عالية", "High") + ": " + counts[1]
                + " • " + t("متوسطة", "Medium") + ": " + counts[2]
                + " • " + t("منخفضة", "Low") + ": " + counts[3], 15, TEXT, true));
        c.addView(text(t("مراجع CVE تصف فئة الثغرة المعروفة للإعداد المعلن، ولا تؤكد أن جهازًا بعينه قابل للاستغلال.",
                "CVE references describe the known vulnerability class for the advertised configuration; they do not confirm a specific device is exploitable."), 12, MUTED, false));
        int shown = 0;
        for (FindingEngine.Finding f : findings) {
            if (shown++ >= 30) break;
            addSpace(c, 10);
            TextView badge = text(" " + f.severityLabel(arabic) + " ", 12, Color.rgb(3, 31, 28), true);
            badge.setBackground(rounded(severityColor(f.severity), 0, 999));
            badge.setPadding(dp(8), dp(3), dp(8), dp(3));
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.addView(badge);
            row.addView(text("  " + f.title(arabic), 15, TEXT, true));
            c.addView(row);
            c.addView(text(t("الدليل: ", "Evidence: ") + f.evidence, 12, MUTED, false));
            c.addView(text(t("الإصلاح: ", "Remediation: ") + f.recommendation(arabic), 13, TEXT, false));
            c.addView(text(t("مرجع: ", "Reference: ") + f.cveReference, 12, BLUE, false));
        }
        if (findings.size() > 30) {
            c.addView(text(t("توجد نتائج إضافية في التقرير الكامل.", "More findings are in the full report."), 13, MUTED, false));
        }
        addSpace(c, 12);
        c.addView(text(t("مقارنة قبل الإصلاح وبعده", "Before/after remediation comparison"), 17, TEXT, true));
        String baseline = prefs.getString("baseline_counts", "");
        if (baseline == null || baseline.isEmpty()) {
            c.addView(text(t("احفظ خط أساس قبل الإصلاح، ثم أعد الفحص بعده لمقارنة أعداد الخطورة.",
                    "Save a baseline before remediation, then rescan afterwards to compare severity counts."), 13, MUTED, false));
        } else {
            int[] base = FindingEngine.decodeCounts(baseline);
            String[] labels = {t("حرجة", "Critical"), t("عالية", "High"), t("متوسطة", "Medium"), t("منخفضة", "Low")};
            c.addView(text(t("خط الأساس", "Baseline") + ": " + prefs.getString("baseline_time", "—"), 13, MUTED, false));
            for (int i = 0; i < 4; i++) {
                int delta = counts[i] - base[i];
                c.addView(text(labels[i] + ": " + base[i] + " → " + counts[i]
                        + " (" + (delta > 0 ? "+" : "") + delta + ")", 14,
                        delta < 0 ? GOOD : delta > 0 ? DANGER : MUTED, delta != 0));
            }
        }
        addSpace(c, 8);
        Button saveBaseline = secondaryButton(t("حفظ الحالة الحالية كخط أساس", "Save current state as baseline"));
        saveBaseline.setOnClickListener(v -> {
            prefs.edit()
                    .putString("baseline_counts", FindingEngine.encodeCounts(counts))
                    .putString("baseline_time", new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date()))
                    .apply();
            Toast.makeText(this, t("تم حفظ خط الأساس.", "Baseline saved."), Toast.LENGTH_SHORT).show();
            showTab(1);
        });
        c.addView(saveBaseline);
        return c;
    }


    private PentestWorkflow.Engagement loadEngagement() {
        return PentestWorkflow.Engagement.decode(prefs.getString("pentest_engagement", ""));
    }

    private void saveEngagement(PentestWorkflow.Engagement e) {
        prefs.edit().putString("pentest_engagement", e.encode()).apply();
    }

    /** Authorized pentest workflow + attack-surface ranking (v4.1.0). */
    private LinearLayout pentestWorkflowCard() {
        final PentestWorkflow.Engagement e = loadEngagement();
        LinearLayout c = card();
        c.addView(text(t("سير عمل اختبار الاختراق المصرّح به", "Authorized penetration-testing workflow"), 18, TEXT, true));
        c.addView(text(t("المرحلة: ", "Phase: ") + e.phase.title(arabic) + " • "
                + PentestWorkflow.progressPercent(e) + "%", 15, TEXT, true));
        StringBuilder phases = new StringBuilder();
        for (PentestWorkflow.Phase ph : PentestWorkflow.Phase.values()) {
            if (phases.length() > 0) phases.append(" ← ");
            phases.append(ph == e.phase ? "[" + ph.title(arabic) + "]" : ph.title(arabic));
        }
        c.addView(text(phases.toString(), 12, MUTED, false));
        String blocker = PentestWorkflow.gateBlocker(e, arabic);
        if (!blocker.isEmpty()) c.addView(text(t("البوابة: ", "Gate: ") + blocker, 13, WARN, false));
        final EditText scope = new EditText(this);
        scope.setHint(t("النطاق (مثال: شبكة بيتي 192.168.1.0/24)", "Scope (e.g. my home LAN 192.168.1.0/24)"));
        scope.setText(e.scopeNote);
        scope.setTextColor(TEXT); scope.setHintTextColor(MUTED);
        c.addView(scope);
        String[][] flagLabels = {
            {t("النطاق محدد ومكتوب", "Scope defined and written"), "scope"},
            {t("أؤكد التصريح الصريح باختبار هذا النطاق", "I confirm explicit authorization for this scope"), "auth"},
            {t("اكتمل الاستطلاع المصرّح به", "Authorized reconnaissance complete"), "recon"},
            {t("اكتمل حصر الأجهزة والخدمات", "Device/service enumeration complete"), "enum"},
            {t("راجعت تقييم الثغرات", "Vulnerability assessment reviewed"), "assess"},
            {t("اكتمل التحقق الآمن غير المدمّر", "Safe non-destructive validation complete"), "valid"},
            {t("راجعت ترتيب المخاطر", "Risk ranking reviewed"), "risk"},
            {t("طبّقت الإصلاح أو وثّقت قبول المخاطر", "Remediation applied or risk accepted"), "remed"},
            {t("أعدت الاختبار بعد الإصلاح", "Retest after remediation complete"), "retest"}};
        boolean[] flagValues = {e.scopeDefined, e.authorized, e.reconDone, e.enumerationDone,
                e.assessmentDone, e.validationDone, e.riskDone, e.remediationDone, e.retestDone};
        final java.util.List<CheckBox> boxes = new ArrayList<>();
        for (int i = 0; i < flagLabels.length; i++) {
            CheckBox box = new CheckBox(this);
            box.setText(flagLabels[i][0]); box.setTextColor(TEXT);
            box.setChecked(flagValues[i]);
            boxes.add(box); c.addView(box);
        }
        addSpace(c, 8);
        Button advance = primaryButton(t("حفظ والتقدّم مرحلة", "Save and advance one phase"));
        advance.setOnClickListener(v -> {
            e.scopeNote = scope.getText().toString().trim();
            e.scopeDefined = boxes.get(0).isChecked() && !e.scopeNote.isEmpty();
            e.authorized = boxes.get(1).isChecked();
            e.reconDone = boxes.get(2).isChecked();
            e.enumerationDone = boxes.get(3).isChecked();
            e.assessmentDone = boxes.get(4).isChecked();
            e.validationDone = boxes.get(5).isChecked();
            e.riskDone = boxes.get(6).isChecked();
            e.remediationDone = boxes.get(7).isChecked();
            e.retestDone = boxes.get(8).isChecked();
            boolean moved = PentestWorkflow.advance(e);
            saveEngagement(e);
            Toast.makeText(this, moved
                    ? t("المرحلة الآن: ", "Phase now: ") + e.phase.title(arabic)
                    : PentestWorkflow.gateBlocker(e, arabic), Toast.LENGTH_LONG).show();
            showTab(1);
        });
        c.addView(advance);
        addSpace(c, 8);
        Button reset = secondaryButton(t("بدء ارتباط جديد (تصفير)", "Start new engagement (reset)"));
        reset.setOnClickListener(v -> {
            saveEngagement(new PentestWorkflow.Engagement());
            showTab(1);
        });
        c.addView(reset);
        java.util.List<PentestWorkflow.Ranked> ranked =
                PentestWorkflow.rankAttackSurface(currentFindings(false));
        addSpace(c, 10);
        c.addView(text(t("ترتيب سطح الهجوم", "Attack-surface ranking"), 16, TEXT, true));
        if (ranked.isEmpty()) {
            c.addView(text(t("افحص أولًا؛ الترتيب يبنى على نتائج حقيقية فقط.",
                    "Scan first; ranking is built only from real findings."), 13, MUTED, false));
        } else {
            c.addView(text(t("الدرجة = وزن الخطورة × الثقة × قابلية الاستغلال. «مؤكد» = إعداد غير آمن لوحظ مباشرة، لا جهاز ثبتت قابليته للاستغلال.",
                    "Score = severity weight x confidence x exploitability. Confirmed = insecure configuration directly observed, not a device proven exploitable."), 12, MUTED, false));
            int shown = 0;
            for (PentestWorkflow.Ranked r : ranked) {
                if (++shown > 10) break;
                c.addView(text(shown + ". [" + r.score + "] " + r.finding.title(arabic) + " — "
                        + (r.confirmation == PentestWorkflow.Confirmation.CONFIRMED_CONFIG
                            ? t("إعداد مؤكد", "confirmed configuration")
                            : t("محتمل", "potential")), 13, TEXT, false));
            }
            c.addView(text(PentestWorkflow.safeValidationPlan(ranked.get(0).finding, arabic), 12, MUTED, false));
        }
        return c;
    }


    private java.util.List<WirelessIntel.Bss> wirelessBssList() {
        java.util.List<WirelessIntel.Bss> out = new ArrayList<>();
        for (ScanResult r : results) {
            int width;
            switch (r.channelWidth) {
                case ScanResult.CHANNEL_WIDTH_40MHZ: width = 40; break;
                case ScanResult.CHANNEL_WIDTH_80MHZ: width = 80; break;
                case ScanResult.CHANNEL_WIDTH_160MHZ:
                case ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ: width = 160; break;
                default: width = 20;
            }
            out.add(new WirelessIntel.Bss(r.SSID, r.BSSID, r.capabilities,
                    r.frequency, r.level, width));
        }
        return out;
    }

    /** Wireless protocol intelligence (v4.2.0): transition, rogue signals, changes. */
    private LinearLayout wirelessIntelCard() {
        LinearLayout c = card();
        c.addView(text(t("ذكاء البروتوكول اللاسلكي", "Wireless protocol intelligence"), 18, TEXT, true));
        java.util.List<WirelessIntel.Bss> list = wirelessBssList();
        if (list.isEmpty()) {
            c.addView(text(t("افحص أولًا؛ التحليل يبنى على نتائج حقيقية فقط.",
                    "Scan first; analysis is built only from real results."), 13, MUTED, false));
            return c;
        }
        WirelessIntel.Summary s = WirelessIntel.summarize(list);
        c.addView(text("2.4 GHz: " + s.band24 + " • 5 GHz: " + s.band5 + " • 6 GHz: " + s.band6, 14, TEXT, true));
        c.addView(text(t("WPA2/WPA3 انتقالي: ", "WPA2/WPA3 transition: ") + s.transition
                + " • " + t("WPA3 وحده: ", "WPA3-only: ") + s.wpa3Only, 14, TEXT, false));
        c.addView(text("PMF — " + t("مطلوب", "required") + ": " + s.pmfRequired
                + " • " + t("قادر", "capable") + ": " + s.pmfCapable
                + " • " + t("متوقع مع WPA3", "expected with WPA3") + ": " + s.pmfExpected
                + " • " + t("غائب/غير معلن", "absent/undeclared") + ": " + s.pmfAbsent, 13, MUTED, false));
        int best5 = WirelessIntel.bestChannel5(list);
        if (best5 > 0) c.addView(text(t("أقل قناة 5GHz ازدحامًا (غير DFS الشائعة): ",
                "Least-loaded common non-DFS 5 GHz channel: ") + best5
                + t(" — التوفر يختلف حسب الدولة.", " — availability varies by country."), 14, GOOD, true));
        for (WirelessIntel.RogueSignal r : WirelessIntel.rogueSignals(list)) {
            c.addView(text((r.suspicious()
                    ? t("⚠ احتمال نقطة وصول مارقة — تحقق بنفسك، ليس إثباتًا: ",
                        "⚠ Possible rogue AP — verify yourself, not proof: ")
                    : t("ملاحظة اختلاف إعداد لنفس الاسم: ", "Same-SSID configuration note: "))
                    + r.ssid + " — " + String.join("; ", r.signals), 13,
                    r.suspicious() ? DANGER : WARN, r.suspicious()));
        }
        String baseline = prefs.getString("wireless_baseline", "");
        java.util.List<WirelessIntel.Change> changes =
                WirelessIntel.configChanges(baseline, list);
        if (baseline == null || baseline.isEmpty()) {
            c.addView(text(t("احفظ خط أساس لاسلكيًا لكشف أي تغيّر لاحق في أمان أو قناة نفس BSSID.",
                    "Save a wireless baseline to detect later security/channel changes for the same BSSID."),
                    13, MUTED, false));
        } else if (changes.isEmpty()) {
            c.addView(text(t("لا تغيّر إعداد منذ خط الأساس (", "No configuration change since baseline (")
                    + prefs.getString("wireless_baseline_time", "—") + ").", 13, GOOD, false));
        } else {
            for (WirelessIntel.Change ch : changes) {
                c.addView(text(t("تغيّر: ", "Change: ") + ch.bssid + " " + ch.detail
                        + (ch.downgrade ? t(" — خفض أمان!", " — security downgrade!") : ""),
                        13, ch.downgrade ? DANGER : WARN, ch.downgrade));
            }
        }
        addSpace(c, 8);
        Button save = secondaryButton(t("حفظ خط الأساس اللاسلكي الحالي", "Save current wireless baseline"));
        save.setOnClickListener(v -> {
            prefs.edit()
                    .putString("wireless_baseline", WirelessIntel.encodeBaseline(wirelessBssList()))
                    .putString("wireless_baseline_time",
                            new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date()))
                    .apply();
            Toast.makeText(this, t("تم حفظ خط الأساس اللاسلكي.", "Wireless baseline saved."),
                    Toast.LENGTH_SHORT).show();
            showTab(1);
        });
        c.addView(save);
        return c;
    }

    private java.util.List<ActiveTestingIntel.HostExposure> activeHostExposures() {
        java.util.List<ActiveTestingIntel.HostExposure> out = new ArrayList<>();
        if (reconResult != null) {
            for (NetworkRecon.Host h : reconResult.hosts) {
                out.add(new ActiveTestingIntel.HostExposure(h.ip, h.gateway, h.self, h.openPorts));
            }
        }
        return out;
    }

    private java.util.List<ActiveTestingIntel.DnsObservation> dnsObservations() {
        java.util.List<ActiveTestingIntel.DnsObservation> out = new ArrayList<>();
        if (dnsResult != null && !dnsResult.server.isEmpty()) {
            out.add(new ActiveTestingIntel.DnsObservation(dnsResult.server, "example.com",
                    dnsResult.answered, dnsResult.rcode, dnsResult.recursionAvailable,
                    dnsResult.addresses, false));
        }
        if (dnsNxResult != null && !dnsNxResult.server.isEmpty()) {
            out.add(new ActiveTestingIntel.DnsObservation(dnsNxResult.server,
                    "nonexistent-wifi-auditor-check.example.com", dnsNxResult.answered,
                    dnsNxResult.rcode, dnsNxResult.recursionAvailable,
                    dnsNxResult.addresses, true));
        }
        return out;
    }

    /** Active-testing depth (v4.3.0): exposure ranking, segmentation, DNS indicators. */
    private LinearLayout activeTestingCard() {
        LinearLayout c = card();
        c.addView(text(t("الاختبار النشط المعمق", "Active-testing depth"), 18, TEXT, true));
        java.util.List<ActiveTestingIntel.HostExposure> hosts = activeHostExposures();
        if (hosts.isEmpty()) {
            c.addView(text(t("شغّل الاستطلاع المصرح به أولًا؛ التحليل يبنى على أجهزة مرصودة حقيقية فقط.",
                    "Run the authorized reconnaissance first; analysis uses only really observed hosts."),
                    13, MUTED, false));
            return c;
        }
        for (ActiveTestingIntel.Exposure e : ActiveTestingIntel.rankExposure(hosts)) {
            if (e.score == 0) continue;
            c.addView(text(e.ip + (e.gateway ? t(" (البوابة)", " (gateway)") : "")
                    + " — " + t("تعرض مرئي محليًا ", "LAN-visible exposure ") + e.score + "/100 "
                    + e.level + " " + e.byCategory.keySet(),
                    13, e.score >= 35 ? DANGER : e.score >= 15 ? WARN : TEXT, e.score >= 35));
            if (e.cleartextManagement) {
                c.addView(text(t("  إدارة بنص واضح (HTTP/Telnet/FTP) — عطّلها أو قيّدها.",
                        "  Cleartext management (HTTP/Telnet/FTP) — disable or restrict it."),
                        12, WARN, false));
            }
        }
        ActiveTestingIntel.Segmentation seg = ActiveTestingIntel.assessSegmentation(hosts);
        c.addView(text(t("التجزئة: ", "Segmentation: ") + seg.hostCount
                + t(" جهاز في ", " hosts in ") + seg.subnet24Count + " /24"
                + (seg.flatNetwork ? t(" — شبكة مسطحة واحدة؛ فعّل شبكة ضيوف/VLAN للأجهزة غير الموثوقة.",
                        " — one flat network; enable a guest network/VLAN for untrusted devices.") : "")
                + (seg.sensitiveWithIot
                        ? t(" أجهزة ملفات/قواعد بيانات تشارك الشبكة مع IoT.", " File/database hosts share a subnet with IoT.") : ""),
                13, seg.flatNetwork || seg.sensitiveWithIot ? WARN : GOOD, false));
        ActiveTestingIntel.DnsAssessment dns = ActiveTestingIntel.assessDns(dnsObservations());
        if (dns.observations == 0) {
            c.addView(text(t("DNS: لا ملاحظات بعد.", "DNS: no observations yet."), 13, MUTED, false));
        } else if (dns.consistent) {
            c.addView(text(t("DNS: لا مؤشرات تلاعب في الملاحظات الحالية (شامل مسبار NXDOMAIN).",
                    "DNS: no manipulation indicators in current observations (incl. NXDOMAIN probe)."),
                    13, GOOD, false));
        } else {
            c.addView(text(t("مؤشرات DNS تحتاج تحققًا، ليست إثبات تلاعب: ",
                    "DNS indicators to verify, not proof of manipulation: ") + dns.indicators,
                    13, WARN, true));
        }
        c.addView(text(t("حدود: التعرض محلي فقط ولا يثبت الانكشاف على الإنترنت؛ العزل لا يُثبت من نقطة واحدة.",
                "Limits: exposure is LAN-only and does not prove Internet exposure; isolation cannot be proven from one vantage point."),
                12, MUTED, false));
        return c;
    }


    private java.util.List<DeviceFingerprint.Evidence> fingerprintEvidence() {
        java.util.List<DeviceFingerprint.Evidence> out = new ArrayList<>();
        if (reconResult != null) {
            for (NetworkRecon.Host h : reconResult.hosts) {
                DeviceFingerprint.Evidence e = new DeviceFingerprint.Evidence(h.ip);
                e.mac = h.mac;
                e.vendor = h.mac.isEmpty() ? "" : VendorDb.lookup(h.mac);
                e.gateway = h.gateway;
                e.self = h.self;
                e.openPorts.addAll(h.openPorts);
                e.banners.addAll(h.banners.values());
                if (!h.ssdpServer.isEmpty()) e.services.add(h.ssdpServer);
                out.add(e);
            }
        }
        return out;
    }

    /** Device fingerprints + known-device registry (v4.4.0, parity 17). */
    private LinearLayout deviceFingerprintCard() {
        LinearLayout c = card();
        c.addView(text(t("بصمة الأجهزة والسجل المعروف", "Device fingerprints & known registry"),
                18, TEXT, true));
        java.util.List<DeviceFingerprint.Evidence> hosts = fingerprintEvidence();
        if (hosts.isEmpty()) {
            c.addView(text(t("شغّل الاستطلاع المصرح به أولًا؛ التصنيف يبنى على أدلة مرصودة فقط.",
                    "Run the authorized reconnaissance first; classification uses only observed evidence."),
                    13, MUTED, false));
            return c;
        }
        java.util.List<DeviceFingerprint.Known> registry = DeviceFingerprint.decodeRegistry(
                prefs.getString("device_registry", ""));
        java.util.Map<String, DeviceFingerprint.Known> byKey = new java.util.HashMap<>();
        for (DeviceFingerprint.Known k : registry) byKey.put(k.key, k);
        int unknownCount = 0;
        for (DeviceFingerprint.Evidence e : hosts) {
            DeviceFingerprint.Result r = DeviceFingerprint.classify(e);
            DeviceFingerprint.Known known = byKey.get(DeviceFingerprint.deviceKey(e));
            boolean isNew = known == null;
            if (isNew) unknownCount++;
            String name = known != null && !known.name.isEmpty() ? " «" + known.name + "»" : "";
            c.addView(text(e.ip + name + " — " + r.type.label(arabic) + " (" + r.confidence
                    + " " + r.score + ")" + (isNew
                            ? t(" • جهاز جديد غير مسجل", " • NEW unregistered device")
                            : t(" • معروف", " • known")),
                    13, isNew ? WARN : TEXT, isNew));
            if (!r.evidence.isEmpty()) {
                c.addView(text("  " + t("الأدلة: ", "Evidence: ") + r.evidence, 12, MUTED, false));
            }
            String advice = r.type.advice(arabic);
            if (!advice.isEmpty()) c.addView(text("  " + advice, 12, MUTED, false));
        }
        c.addView(text(t("أجهزة غير مسجلة: ", "Unregistered devices: ") + unknownCount
                + t(" — النوع استنتاج من الأدلة وليس إثباتًا.",
                        " — type is inferred from evidence, not proof."), 12, MUTED, false));
        Button save = secondaryButton(t("حفظ الأجهزة الحالية كمعروفة",
                "Save current devices as known"));
        save.setOnClickListener(v -> {
            DeviceFingerprint.Merge m = DeviceFingerprint.mergeRegistry(
                    DeviceFingerprint.decodeRegistry(prefs.getString("device_registry", "")),
                    fingerprintEvidence(), System.currentTimeMillis());
            prefs.edit().putString("device_registry",
                    DeviceFingerprint.encodeRegistry(m.registry)).apply();
            Toast.makeText(this, t("تم الحفظ. أجهزة جديدة: ", "Saved. New devices: ")
                    + m.newKeys.size(), Toast.LENGTH_SHORT).show();
            showTab(currentTab);
        });
        c.addView(save);
        final EditText renameBox = new EditText(this);
        renameBox.setHint(t("تسمية جهاز: 192.168.1.5=كاميرا الباب",
                "Name a device: 192.168.1.5=Door camera"));
        c.addView(renameBox);
        Button rename = secondaryButton(t("حفظ اسم الجهاز", "Save device name"));
        rename.setOnClickListener(v -> {
            String raw = renameBox.getText() == null ? "" : renameBox.getText().toString();
            int eq = raw.indexOf('=');
            if (eq <= 0) {
                Toast.makeText(this, t("الصيغة: IP=الاسم", "Format: IP=name"),
                        Toast.LENGTH_SHORT).show();
                return;
            }
            String ip = raw.substring(0, eq).trim();
            String name = raw.substring(eq + 1).trim();
            java.util.List<DeviceFingerprint.Known> reg = DeviceFingerprint.decodeRegistry(
                    prefs.getString("device_registry", ""));
            boolean done = false;
            for (DeviceFingerprint.Evidence e : fingerprintEvidence()) {
                if (e.ip.equals(ip)) {
                    done = DeviceFingerprint.rename(reg,
                            DeviceFingerprint.deviceKey(e), name, null);
                    break;
                }
            }
            if (done) {
                prefs.edit().putString("device_registry",
                        DeviceFingerprint.encodeRegistry(reg)).apply();
                Toast.makeText(this, t("تم حفظ الاسم.", "Name saved."),
                        Toast.LENGTH_SHORT).show();
                showTab(currentTab);
            } else {
                Toast.makeText(this, t("احفظ الأجهزة كمعروفة أولًا ثم سمّها.",
                        "Save devices as known first, then name them."),
                        Toast.LENGTH_SHORT).show();
            }
        });
        c.addView(rename);
        return c;
    }

    private java.util.List<ChannelVisuals.Span> channelSpans() {
        java.util.List<ChannelVisuals.Span> out = new ArrayList<>();
        for (ScanResult r : results) {
            int width;
            switch (r.channelWidth) {
                case ScanResult.CHANNEL_WIDTH_40MHZ: width = 40; break;
                case ScanResult.CHANNEL_WIDTH_80MHZ: width = 80; break;
                case ScanResult.CHANNEL_WIDTH_160MHZ:
                case ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ: width = 160; break;
                default: width = 20;
            }
            out.add(new ChannelVisuals.Span(r.SSID, r.frequency, width, r.level));
        }
        return out;
    }

    /** Channel spectrum + coverage heatmap + placement (v4.5.0, parity 18). */
    private LinearLayout channelVisualsCard() {
        LinearLayout c = card();
        c.addView(text(t("رسم القنوات وخريطة التغطية", "Channel spectrum & coverage map"), 18, TEXT, true));
        java.util.List<ChannelVisuals.Span> spans = channelSpans();
        int[] palette = {BLUE, GOOD, WARN, DANGER,
                Color.rgb(150, 110, 255), Color.rgb(255, 130, 180), Color.rgb(0, 200, 200)};
        for (String band : new String[]{"2.4 GHz", "5 GHz", "6 GHz"}) {
            java.util.List<ChannelVisuals.Span> inBand = ChannelVisuals.spansForBand(spans, band);
            if (inBand.isEmpty()) continue;
            c.addView(text(band + " — " + inBand.size() + " " + t("شبكة", "APs"), 15, TEXT, true));
            c.addView(new SpectrumView(this, inBand, band, palette, TEXT,
                    t("رسم طيف قنوات ", "Channel spectrum graph ") + band));
            ChannelVisuals.ChannelAdvice a = ChannelVisuals.adviseBand(spans, band);
            if (a != null) {
                c.addView(text(t("أقل قناة ازدحامًا: ", "Least-loaded channel: ") + a.bestChannel
                        + t(" • الأكثر ازدحامًا: ", " • most-loaded: ") + a.worstChannel
                        + t(" (حمل تقديري من الإشارة والتداخل، ليس قياس بث فعلي)",
                             " (load estimated from signal+overlap, not measured airtime)"),
                        13, MUTED, false));
            }
        }
        java.util.List<SurveyStore.Sample> samples =
                SurveyStore.parse(prefs.getString("survey_samples", ""));
        java.util.List<ChannelVisuals.Cell> cells = ChannelVisuals.heatmapCells(samples);
        c.addView(text(t("خريطة تغطية الأماكن المسجلة", "Recorded-places coverage grid"), 15, TEXT, true));
        if (cells.isEmpty()) {
            c.addView(text(t("سجّل قياسات من تبويب المسح الموقعي لتظهر الخريطة هنا.",
                    "Record measurements in the Survey tab and the grid appears here."), 13, MUTED, false));
        } else {
            c.addView(new HeatmapView(this, cells,
                    t("شبكة تغطية الأماكن المسجلة", "Recorded places coverage grid")));
            c.addView(text(t("شبكة أماكن بأسماء كتبتها أنت، ليست مخططًا للمكان.",
                    "A grid of places you named, not a floor plan."), 12, MUTED, false));
            for (String line : ChannelVisuals.placementAdvice(cells, arabic)) {
                c.addView(text("• " + line, 13, MUTED, false));
            }
            ChannelVisuals.Trend trend = ChannelVisuals.signalTrend(samples, null);
            if (trend != null && trend.points > 1) {
                c.addView(text(t("اتجاه الإشارة عبر القياسات: ", "Signal trend across measurements: ")
                        + trend.firstLevel + " ← " + trend.lastLevel + " dBm ("
                        + (trend.deltaDb >= 0 ? "+" : "") + trend.deltaDb + " dB, "
                        + t("متوسط ", "avg ") + trend.avgLevel + " dBm)", 13, MUTED, false));
            }
        }
        return c;
    }

    private LinearLayout securityChartCard() {
        LinearLayout chartCard = card();
        chartCard.addView(text(t("رسوم الأمان والقنوات", "Security and channel charts"), 18, TEXT, true));
        int strong = 0, medium = 0, weak = 0;
        for (ScanResult r : results) {
            int score = AuditEngine.analyze(r.capabilities).score;
            if (score >= 80) strong++; else if (score >= 50) medium++; else weak++;
        }
        List<ChartView.Bar> securityBars = new ArrayList<>();
        securityBars.add(new ChartView.Bar(t("قوي", "Strong"), strong, GOOD));
        securityBars.add(new ChartView.Bar(t("متوسط", "Medium"), medium, WARN));
        securityBars.add(new ChartView.Bar(t("ضعيف", "Weak"), weak, DANGER));
        chartCard.addView(new ChartView(this, securityBars, TEXT,
                t("رسم توزيع أمان الشبكات", "Network security distribution chart")));
        List<ChartView.Bar> channelBars = new ArrayList<>();
        for (int ch : new int[]{1, 6, 11}) {
            int count = 0;
            for (ScanResult r : results) {
                if (r.frequency < 3000 && AuditEngine.channelFromFrequency(r.frequency) == ch) count++;
            }
            channelBars.add(new ChartView.Bar("Ch " + ch, count, BLUE));
        }
        chartCard.addView(new ChartView(this, channelBars, TEXT,
                t("رسم ازدحام قنوات 2.4 جيجاهرتز", "2.4 GHz channel congestion chart")));
        return chartCard;
    }

    private LinearLayout historyCard() {
        LinearLayout c = card();
        c.addView(text(t("سجل لقطات الفحص", "Scan snapshot history"), 18, TEXT, true));
        String history = prefs.getString("scan_history", "");
        if (history == null || history.trim().isEmpty()) {
            c.addView(text(t("لا يوجد سجل بعد. احفظ لقطة من الرئيسية في الوضع الاحترافي.",
                    "No history yet. Save a snapshot from Home in Pro mode."), 14, MUTED, false));
        } else {
            for (String line : history.split("\n")) {
                if (!line.trim().isEmpty()) c.addView(text("• " + line, 13, MUTED, false));
            }
            addSpace(c, 8);
            Button clear = secondaryButton(t("مسح السجل", "Clear history"));
            clear.setOnClickListener(v -> {
                prefs.edit().remove("scan_history").apply();
                showTab(currentTab);
            });
            c.addView(clear);
        }
        return c;
    }

    private String formatIp(int ip) {
        return (ip & 0xff) + "." + ((ip >> 8) & 0xff) + "."
                + ((ip >> 16) & 0xff) + "." + ((ip >> 24) & 0xff);
    }

    private String gatewayIp() {
        try {
            if (wifiManager == null) return "";
            DhcpInfo dhcp = wifiManager.getDhcpInfo();
            if (dhcp != null && dhcp.gateway != 0) return formatIp(dhcp.gateway);
        } catch (Exception ignored) {}
        return "";
    }

    private LinearLayout postureCard() {
        LinearLayout c = card();
        c.addView(text(t("الوضع الأمني الشامل", "Overall security posture"), 19, TEXT, true));
        List<FindingEngine.Finding> findings = currentFindings(false);
        if (results.isEmpty() && reconResult == null) {
            c.addView(text(t("افحص الشبكات أولًا، وشغّل الاستطلاع المصرح به لشبكتك، لتظهر الدرجة الشاملة وأهم الإجراءات.",
                    "Scan networks first and run authorized reconnaissance on your network to see the overall grade and top actions."), 14, MUTED, false));
            return c;
        }
        int[] counts = FindingEngine.severityCounts(findings);
        int score = FindingEngine.postureScore(counts);
        String grade = FindingEngine.postureGrade(score);
        int gradeColor = score >= 75 ? GOOD : score >= 55 ? WARN : DANGER;
        TextView gradeView = text(grade + "  •  " + score + "/100", 30, gradeColor, true);
        gradeView.setContentDescription(t("الدرجة الأمنية الشاملة ", "Overall security grade ")
                + grade + t("، النتيجة ", ", score ") + score + t(" من 100", " of 100"));
        c.addView(gradeView);
        c.addView(text(t("حرجة", "Critical") + ": " + counts[0] + " • "
                + t("عالية", "High") + ": " + counts[1] + " • "
                + t("متوسطة", "Medium") + ": " + counts[2] + " • "
                + t("منخفضة", "Low") + ": " + counts[3]
                + (reconResult == null
                        ? " • " + t("الاستطلاع لم يعمل بعد", "reconnaissance not run yet")
                        : " • " + reconResult.hosts.size() + " " + t("جهاز في الشبكة", "LAN hosts")),
                14, TEXT, false));
        c.addView(text(t("الدرجة ملخص شفاف الأوزان (حرجة ‎-25، عالية ‎-12، متوسطة ‎-5، منخفضة ‎-1) وليست شهادة؛ النتائج بالأدلة هي المرجع.",
                "The grade is a transparent weighted summary (Critical -25, High -12, Medium -5, Low -1), not a certification; findings with evidence are the reference."), 11, MUTED, false));
        if (!findings.isEmpty()) {
            addSpace(c, 8);
            c.addView(text(t("أهم الإجراءات الآن", "Top actions now"), 16, TEXT, true));
            int shown = 0;
            java.util.Set<String> seen = new java.util.HashSet<>();
            for (FindingEngine.Finding f : findings) {
                if (shown >= 3) break;
                if (!seen.add(f.titleEn)) continue;
                shown++;
                c.addView(text(shown + ". [" + f.severityLabel(arabic) + "] "
                        + f.title(arabic) + " — " + f.recommendation(arabic), 13, TEXT, false));
            }
        } else {
            c.addView(text(t("لا نتائج حالية. أعد الفحص بعد أي تغيير في الشبكة.",
                    "No current findings. Rescan after any network change."), 14, GOOD, false));
        }
        return c;
    }

    private LinearLayout knowledgeCard() {
        LinearLayout c = card();
        c.addView(text(t("المعرفة الأمنية الموثقة", "Authoritative security knowledge"), 19, TEXT, true));
        c.addView(text(t("مصادر رسمية محولة لفحوص وأولويات وبحث يعمل دون اتصال: NIST SP 800-153، NIST NVD، MITRE ATT&CK، CISA KEV (كتالوج "
                        + KnowledgeBase.KEV_CATALOG_VERSION + ")، OWASP MAS، وثائق أندرويد، ومرجع Nmap. آخر استرجاع: "
                        + KnowledgeBase.RETRIEVED + ".",
                "Official sources turned into checks, priorities and offline search: NIST SP 800-153, NIST NVD, MITRE ATT&CK, CISA KEV (catalog "
                        + KnowledgeBase.KEV_CATALOG_VERSION + "), OWASP MAS, Android documentation, and the Nmap reference. Retrieved "
                        + KnowledgeBase.RETRIEVED + "."), 12, MUTED, false));

        // NIST executable checklist from current evidence
        KnowledgeBase.CheckContext ctx = new KnowledgeBase.CheckContext();
        ctx.scanRun = !results.isEmpty();
        ScanResult connected = connectedResult();
        if (connected != null) {
            ctx.connectedSecurity = AuditEngine.analyze(connected.capabilities).security;
        }
        for (String caps : capabilitiesList()) {
            if (caps != null && caps.toUpperCase(Locale.US).contains("WPS")) {
                ctx.wpsAdvertised = true;
            }
        }
        ctx.reconRun = reconResult != null;
        if (reconResult != null) {
            ctx.upnpAnswered = reconResult.upnpAnswered;
            for (NetworkRecon.Host host : reconResult.hosts) {
                if (!host.gateway) continue;
                ctx.httpAdminOpen = host.openPorts.contains(80) || host.openPorts.contains(8080);
                ctx.httpsAdminOpen = host.openPorts.contains(443) || host.openPorts.contains(8443);
            }
        }
        ctx.dnsChecked = dnsResult != null && !dnsResult.server.isEmpty();
        ctx.dnsAnswered = dnsResult != null && dnsResult.answered;
        addSpace(c, 8);
        c.addView(text(t("فحوص NIST SP 800-153 القابلة للتنفيذ", "NIST SP 800-153 executable checks"), 16, TEXT, true));
        for (KnowledgeBase.CheckResult check : KnowledgeBase.nistChecks(ctx)) {
            int color = "PASS".equals(check.status) ? GOOD
                    : "FAIL".equals(check.status) ? DANGER : MUTED;
            String label = "PASS".equals(check.status) ? t("ناجح", "PASS")
                    : "FAIL".equals(check.status) ? t("فاشل", "FAIL") : t("غير معروف", "UNKNOWN");
            c.addView(text("[" + label + "] " + check.title(arabic) + " — " + check.evidence(arabic),
                    13, color, "FAIL".equals(check.status)));
        }
        c.addView(text(t("غير معروف يعني لا دليل بعد، لا نجاحًا مفترضًا. شغّل الفحص والاستطلاع المصرح به لتتحول الفحوص لنتائج بالأدلة.",
                "UNKNOWN means no evidence yet, not assumed success. Run the scan and authorized reconnaissance to turn checks into evidence-based results."), 11, MUTED, false));


        // MITRE ATT&CK exposure detection from current evidence
        addSpace(c, 10);
        c.addView(text(t("كشف تعرض MITRE ATT&CK", "MITRE ATT&CK exposure detection"), 16, TEXT, true));
        java.util.List<ThreatIntel.Exposure> exposures =
                ThreatIntel.mitreExposure(currentFindings(false), reconResult);
        if (exposures.isEmpty()) {
            c.addView(text(t("لا تعرض مكتشف من الأدلة الحالية. شغّل الفحص والاستطلاع المصرح به لتفعيل الكشف.",
                    "No exposure detected from current evidence. Run the scan and authorized reconnaissance to activate detection."), 13, MUTED, false));
        } else {
            for (ThreatIntel.Exposure exposure : exposures) {
                addSpace(c, 6);
                c.addView(text(exposure.techniqueId + " " + exposure.name(arabic)
                        + " (" + exposure.evidence.size() + ")", 14, WARN, true));
                int shownEvidence = 0;
                for (String evidence : exposure.evidence) {
                    if (shownEvidence++ >= 4) break;
                    c.addView(text("• " + evidence, 12, MUTED, false));
                }
                c.addView(text(t("الكشف/الإصلاح: ", "Detection/remediation: ")
                        + exposure.detection(arabic), 12, TEXT, false));
            }
            c.addView(text(t("التعرض يعني أن الإعداد المرصود يتيح فئة التقنية، لا إثبات هجوم واقع.",
                    "Exposure means the observed configuration enables the technique class, not proof of an actual attack."), 11, MUTED, false));
        }

        // OWASP MAS runtime self-check from actual app facts
        addSpace(c, 10);
        c.addView(text(t("فحص OWASP الذاتي وقت التشغيل", "OWASP runtime self-check"), 16, TEXT, true));
        ThreatIntel.AppFacts appFacts = new ThreatIntel.AppFacts();
        try {
            android.content.pm.ApplicationInfo info = getApplicationInfo();
            appFacts.backupAllowed =
                    (info.flags & android.content.pm.ApplicationInfo.FLAG_ALLOW_BACKUP) != 0;
            appFacts.debuggable =
                    (info.flags & android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE) != 0;
            appFacts.cleartextAllowed =
                    android.security.NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted();
            String[] permissions = getPackageManager()
                    .getPackageInfo(getPackageName(), android.content.pm.PackageManager.GET_PERMISSIONS)
                    .requestedPermissions;
            appFacts.permissionCount = permissions == null ? 0 : permissions.length;
            if (permissions != null) {
                for (String permission : permissions) {
                    if ("android.permission.INTERNET".equals(permission)) {
                        appFacts.hasInternetPermission = true;
                    }
                }
            }
        } catch (Exception ignored) {}
        for (ThreatIntel.SelfCheck check : ThreatIntel.owaspSelfCheck(appFacts)) {
            int color = "PASS".equals(check.status) ? GOOD : DANGER;
            c.addView(text("[" + check.status + "] " + check.title(arabic)
                    + " — " + check.evidence(arabic), 13, color, false));
        }

        // Android capability validation from live device facts
        addSpace(c, 10);
        c.addView(text(t("مدقق قدرات أندرويد", "Android capability validator"), 16, TEXT, true));
        ThreatIntel.DeviceFacts deviceFacts = new ThreatIntel.DeviceFacts();
        deviceFacts.sdkInt = Build.VERSION.SDK_INT;
        try {
            deviceFacts.wifiEnabled = wifiManager != null && wifiManager.isWifiEnabled();
            deviceFacts.locationPermissionGranted = checkSelfPermission(
                    android.Manifest.permission.ACCESS_FINE_LOCATION)
                    == android.content.pm.PackageManager.PERMISSION_GRANTED;
            android.location.LocationManager lm =
                    (android.location.LocationManager) getSystemService(LOCATION_SERVICE);
            deviceFacts.locationServicesOn = lm != null
                    && (lm.isProviderEnabled(android.location.LocationManager.GPS_PROVIDER)
                    || lm.isProviderEnabled(android.location.LocationManager.NETWORK_PROVIDER));
            if (wifiManager != null) {
                deviceFacts.band5Supported = wifiManager.is5GHzBandSupported();
                if (Build.VERSION.SDK_INT >= 31) {
                    deviceFacts.band6Supported = wifiManager.is6GHzBandSupported();
                }
            }
        } catch (Exception ignored) {}
        for (ThreatIntel.SelfCheck check : ThreatIntel.androidCapabilityCheck(deviceFacts)) {
            int color = "PASS".equals(check.status) ? GOOD : DANGER;
            c.addView(text("[" + check.status + "] " + check.title(arabic)
                    + " — " + check.evidence(arabic), 13, color, false));
        }

        // Offline search
        addSpace(c, 10);
        c.addView(text(t("بحث المعرفة دون اتصال", "Offline knowledge search"), 16, TEXT, true));
        final EditText query = new EditText(this);
        query.setHint(t("مثال: WPS أو SMB أو T1046 أو CVE-2019-0708", "e.g. WPS, SMB, T1046, CVE-2019-0708"));
        query.setTextColor(TEXT);
        query.setHintTextColor(MUTED);
        c.addView(query);
        final LinearLayout searchResults = new LinearLayout(this);
        searchResults.setOrientation(LinearLayout.VERTICAL);
        Button search = primaryButton(t("بحث", "Search"));
        search.setOnClickListener(v -> {
            searchResults.removeAllViews();
            java.util.List<KnowledgeBase.Entry> hits =
                    KnowledgeBase.search(query.getText().toString());
            if (hits.isEmpty()) {
                searchResults.addView(text(t("لا نتائج في القاعدة المحلية. جرّب مصطلحًا آخر أو رقم CVE أو تقنية MITRE.",
                        "No results in the local base. Try another term, a CVE ID, or a MITRE technique."), 13, MUTED, false));
            }
            int shown = 0;
            for (KnowledgeBase.Entry entry : hits) {
                if (shown++ >= 12) break;
                addSpace(searchResults, 8);
                searchResults.addView(text(entry.category + " • " + entry.title(arabic), 14, TEXT, true));
                searchResults.addView(text(entry.body(arabic), 13, MUTED, false));
                searchResults.addView(text(t("المصدر: ", "Source: ") + entry.source, 11, BLUE, false));
            }
        });
        addSpace(c, 6);
        c.addView(search);
        c.addView(searchResults);

        // Vulnerability center: KEV entries ranked by CVSS
        addSpace(c, 10);
        c.addView(text(t("مركز الثغرات — CISA KEV مرتبة بـ CVSS", "Vulnerability center — CISA KEV ranked by CVSS"), 16, TEXT, true));
        c.addView(text(t("درجات CVSS v3.1 من NIST NVD (استرجعت 2026-12-17). الانطباق يحتاج دليل منتج وإصدار؛ المنفذ المفتوح وحده ليس إثبات إصابة.",
                "CVSS v3.1 scores from NIST NVD (retrieved 2026-12-17). Applicability needs product/version evidence; an open port alone is not proof of compromise."), 11, MUTED, false));
        java.util.List<KnowledgeBase.KevEntry> ranked =
                new java.util.ArrayList<>(java.util.Arrays.asList(KnowledgeBase.KEV));
        java.util.Collections.sort(ranked, (a, b) -> Double.compare(b.cvssScore, a.cvssScore));
        for (KnowledgeBase.KevEntry kev : ranked) {
            int color = kev.cvssScore >= 9.0 ? DANGER : WARN;
            c.addView(text(kev.cve + " • CVSS " + kev.cvssScore + " " + kev.cvssSeverity
                    + " • " + kev.vendorProduct
                    + ("Known".equals(kev.ransomware)
                            ? t(" • فدية معروفة", " • known ransomware") : ""),
                    13, color, kev.cvssScore >= 9.8));
        }

        addSpace(c, 10);
        c.addView(text(t("المصادر والتراخيص وحالة التحديث", "Sources, licenses and update status"), 16, TEXT, true));
        for (KnowledgeBase.Source source : KnowledgeBase.SOURCES) {
            c.addView(text("• " + source.name + " — " + source.version + " — "
                    + source.license + " — " + source.updateStatus, 11, MUTED, false));
        }
        return c;
    }

    private LinearLayout adminToolsCard() {
        LinearLayout c = card();
        c.addView(text(t("أدوات إدارة الشبكة الاحترافية", "Professional network admin tools"), 19, TEXT, true));
        c.addView(text(t("Wake-on-LAN لأجهزتك، Ping وتتبّع مسار، فحص منافذ، حاسبة شبكة، بحث DNS، وزمن استجابة البوابة. الأهداف النشطة عناوين خاصة فقط.",
                "Wake-on-LAN for your devices, ping and traceroute, port check, subnet calculator, DNS lookup, and gateway latency. Active targets are private addresses only."), 12, MUTED, false));
        final TextView output = text("", 13, BLUE, false);

        // Wake-on-LAN
        addSpace(c, 8);
        c.addView(text("Wake-on-LAN", 15, TEXT, true));
        final EditText macInput = new EditText(this);
        macInput.setHint("AA:BB:CC:DD:EE:FF");
        macInput.setTextColor(TEXT);
        macInput.setHintTextColor(MUTED);
        c.addView(macInput);
        Button wol = secondaryButton(t("إيقاظ الجهاز", "Wake device"));
        wol.setOnClickListener(v -> {
            String mac = macInput.getText().toString();
            if (AdminTools.parseMac(mac) == null) {
                output.setText(t("عنوان MAC غير صالح.", "Invalid MAC address."));
                return;
            }
            new Thread(() -> {
                boolean sent = AdminTools.sendWakeOnLan(mac, "");
                handler.post(() -> output.setText(sent
                        ? t("أُرسلت حزمة الإيقاظ إلى ", "Magic packet sent to ") + mac
                        : t("تعذر إرسال حزمة الإيقاظ.", "Could not send the magic packet.")));
            }).start();
        });
        c.addView(wol);

        // Ping + custom ports
        addSpace(c, 10);
        c.addView(text(t("Ping وفحص منافذ مخصص", "Ping and custom port check"), 15, TEXT, true));
        final EditText ipInput = new EditText(this);
        ipInput.setHint(t("عنوان خاص، مثال 192.168.1.1", "Private IP, e.g. 192.168.1.1"));
        ipInput.setTextColor(TEXT);
        ipInput.setHintTextColor(MUTED);
        c.addView(ipInput);
        final EditText portsInput = new EditText(this);
        portsInput.setHint(t("منافذ: 80,443,22 أو 8000-8010", "Ports: 80,443,22 or 8000-8010"));
        portsInput.setTextColor(TEXT);
        portsInput.setHintTextColor(MUTED);
        c.addView(portsInput);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button pingButton = secondaryButton("Ping");
        pingButton.setOnClickListener(v -> {
            String ip = ipInput.getText().toString().trim();
            if (!AdminTools.isPrivateTarget(ip)) {
                output.setText(t("هدف خاص فقط؛ العناوين العامة مرفوضة.",
                        "Private target only; public addresses are refused."));
                return;
            }
            output.setText(t("جارٍ Ping…", "Pinging…"));
            new Thread(() -> {
                AdminTools.PingResult result = AdminTools.ping(ip, 4);
                handler.post(() -> output.setText(result.timesMs.isEmpty()
                        ? t("لا رد من ", "No reply from ") + ip
                                + t(" (فقد 100%)", " (100% loss)")
                        : "Ping " + ip + ": " + String.format(Locale.US, "%.1f", result.averageMs())
                                + " ms • jitter " + String.format(Locale.US, "%.1f", result.jitterMs())
                                + " ms • loss " + result.lossPercent() + "%"));
            }).start();
        });
        Button portsButton = secondaryButton(t("فحص المنافذ", "Check ports"));
        portsButton.setOnClickListener(v -> {
            String ip = ipInput.getText().toString().trim();
            java.util.List<Integer> ports =
                    AdminTools.parsePortList(portsInput.getText().toString());
            if (!AdminTools.isPrivateTarget(ip) || ports.isEmpty()) {
                output.setText(t("أدخل عنوانًا خاصًا وقائمة منافذ صالحة.",
                        "Enter a private IP and a valid port list."));
                return;
            }
            output.setText(t("جارٍ فحص المنافذ…", "Checking ports…"));
            new Thread(() -> {
                java.util.List<Integer> open = AdminTools.checkPorts(ip, ports);
                handler.post(() -> output.setText(open.isEmpty()
                        ? t("لا منافذ مفتوحة من القائمة على ", "No listed ports open on ") + ip
                        : t("منافذ مفتوحة على ", "Open ports on ") + ip + ": " + open));
            }).start();
        });
        row.addView(pingButton);
        row.addView(portsButton);
        c.addView(row);
        // Port profiles fill the field above; nothing scans until tapped.
        LinearLayout profileRow = new LinearLayout(this);
        profileRow.setOrientation(LinearLayout.HORIZONTAL);
        String[][] profiles = {
                {"quick", t("منافذ سريعة", "Quick ports")},
                {"common", t("منافذ شائعة", "Common ports")},
                {"extended", t("منافذ موسّعة", "Extended ports")}};
        for (final String[] profile : profiles) {
            Button chip = secondaryButton(profile[1]);
            chip.setOnClickListener(v -> {
                portsInput.setText(NetworkTools.portProfileCsv(profile[0]));
                output.setText(t("امتلأت قائمة المنافذ؛ اضغط «فحص المنافذ» للبدء.",
                        "Port list filled; tap \"Check ports\" to start."));
            });
            profileRow.addView(chip);
        }
        c.addView(profileRow);
        Button traceButton = secondaryButton(t("تتبّع المسار إلى العنوان أعلاه",
                "Traceroute to the address above"));
        traceButton.setOnClickListener(v -> {
            String ip = ipInput.getText().toString().trim();
            if (!AdminTools.isPrivateTarget(ip)) {
                output.setText(t("هدف خاص فقط؛ العناوين العامة مرفوضة.",
                        "Private target only; public addresses are refused."));
                return;
            }
            output.setText(t("جارٍ تتبّع المسار…", "Tracing route…"));
            new Thread(() -> {
                AdminTools.TraceResult result = AdminTools.traceroute(ip, 15);
                handler.post(() -> {
                    if (!result.error.isEmpty() && result.hops.isEmpty()) {
                        output.setText(t("تعذّر تتبّع المسار على هذا الجهاز.",
                                "Traceroute could not run on this device."));
                        return;
                    }
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < result.hops.size(); i++) {
                        NetworkTools.Hop hop = result.hops.get(i);
                        if (sb.length() > 0) sb.append('\n');
                        sb.append(i + 1).append(". ")
                                .append(hop.ip.isEmpty() ? "*" : hop.ip);
                        if (hop.ms != null) {
                            sb.append(" • ").append(String.format(Locale.US, "%.1f", hop.ms))
                                    .append(" ms");
                        }
                    }
                    sb.append('\n').append(result.reached
                            ? t("وصل إلى الهدف.", "Reached the target.")
                            : t("لم يصل إلى الهدف خلال 15 خطوة.",
                                    "Target not reached within 15 hops."));
                    output.setText(sb.toString());
                });
            }).start();
        });
        c.addView(traceButton);

        // Subnet calculator + offline IP info (no whois, no network)
        addSpace(c, 10);
        c.addView(text(t("حاسبة الشبكة ومعلومات العنوان", "Subnet calculator & IP info"),
                15, TEXT, true));
        final EditText subnetInput = new EditText(this);
        subnetInput.setHint(t("مثال 192.168.1.10/24 أو عنوان فقط",
                "e.g. 192.168.1.10/24, or a plain IP"));
        subnetInput.setTextColor(TEXT);
        subnetInput.setHintTextColor(MUTED);
        c.addView(subnetInput);
        Button subnetButton = secondaryButton(t("احسب", "Calculate"));
        subnetButton.setOnClickListener(v -> {
            String input = subnetInput.getText().toString().trim();
            if (input.contains("/")) {
                NetworkTools.Subnet subnet = NetworkTools.subnet(input);
                if (subnet == null) {
                    output.setText(t("صيغة غير صالحة؛ اكتب عنوانًا ثم / ثم رقمًا من 0 إلى 32.",
                            "Invalid format; write an IP, then /, then 0-32."));
                    return;
                }
                NetworkTools.IpInfo info = NetworkTools.ipInfo(subnet.ip);
                output.setText(subnet.ip + "/" + subnet.prefix + "\n"
                        + t("الشبكة: ", "Network: ") + subnet.network + "\n"
                        + t("البث: ", "Broadcast: ") + subnet.broadcast + "\n"
                        + t("الأجهزة: ", "Hosts: ") + subnet.firstHost + " – "
                        + subnet.lastHost + " (" + subnet.hostCount + ")\n"
                        + t("القناع: ", "Netmask: ") + subnet.netmask
                        + " • Wildcard: " + subnet.wildcard
                        + (info == null ? "" : "\n" + info.rangeName));
            } else {
                NetworkTools.IpInfo info = NetworkTools.ipInfo(input);
                output.setText(info == null
                        ? t("عنوان غير صالح.", "Invalid IP address.")
                        : info.ip + " — " + info.scope + "\n" + info.rangeName + "\n"
                                + t("معلومات محلية دون إنترنت، وليست بحث whois عن المالك.",
                                        "Offline local info, not a whois ownership lookup."));
            }
        });
        c.addView(subnetButton);

        // DNS lookup
        addSpace(c, 10);
        c.addView(text(t("بحث DNS", "DNS lookup"), 15, TEXT, true));
        final EditText hostInput = new EditText(this);
        hostInput.setHint("example.com");
        hostInput.setTextColor(TEXT);
        hostInput.setHintTextColor(MUTED);
        c.addView(hostInput);
        Button dnsButton = secondaryButton(t("بحث", "Look up"));
        dnsButton.setOnClickListener(v -> {
            String host = hostInput.getText().toString().trim();
            if (!AdminTools.isValidHostname(host)) {
                output.setText(t("اسم مضيف غير صالح.", "Invalid hostname."));
                return;
            }
            output.setText(t("جارٍ البحث…", "Looking up…"));
            new Thread(() -> {
                java.util.List<String> addresses = AdminTools.dnsLookup(host);
                handler.post(() -> output.setText(addresses.isEmpty()
                        ? t("لا نتائج لـ ", "No results for ") + host
                        : host + " → " + addresses));
            }).start();
        });
        c.addView(dnsButton);

        // Gateway latency + saved history (last 50 measurements, on-device)
        addSpace(c, 10);
        final TextView latencyHistory = text(latencyHistoryText(), 13, MUTED, false);
        Button latencyButton = secondaryButton(t("قياس زمن استجابة البوابة", "Measure gateway latency"));
        latencyButton.setOnClickListener(v -> {
            String gw = currentGateway();
            if (!AdminTools.isPrivateTarget(gw)) {
                output.setText(t("اتصل بشبكتك أولًا لقياس البوابة.",
                        "Connect to your network first to measure the gateway."));
                return;
            }
            output.setText(t("جارٍ القياس…", "Measuring…"));
            new Thread(() -> {
                AdminTools.PingResult result = AdminTools.gatewayLatency(gw, 5);
                handler.post(() -> {
                    if (result.timesMs.isEmpty()) {
                        output.setText(t("البوابة لا ترد على القياس.",
                                "Gateway did not answer the measurement."));
                        return;
                    }
                    String encoded = NetworkTools.appendLatency(
                            prefs.getString("latency_history", ""),
                            System.currentTimeMillis(), result.averageMs(), 50);
                    prefs.edit().putString("latency_history", encoded).apply();
                    latencyHistory.setText(latencyHistoryText());
                    output.setText(t("البوابة ", "Gateway ") + gw + ": "
                            + String.format(Locale.US, "%.1f", result.averageMs())
                            + " ms • jitter " + String.format(Locale.US, "%.1f", result.jitterMs())
                            + " ms • loss " + result.lossPercent() + "%");
                });
            }).start();
        });
        c.addView(latencyButton);
        c.addView(latencyHistory);
        addSpace(c, 8);
        c.addView(output);
        return c;
    }

    /** Plain summary of saved gateway-latency measurements (v4.7.0). */
    private String latencyHistoryText() {
        java.util.List<NetworkTools.LatencySample> samples = NetworkTools.decodeLatency(
                prefs.getString("latency_history", ""));
        if (samples.isEmpty()) {
            return t("لا قياسات محفوظة بعد؛ أول قياس سيظهر هنا.",
                    "No saved measurements yet; the first one will appear here.");
        }
        NetworkTools.LatencyStats stats = NetworkTools.latencyStats(samples);
        StringBuilder last = new StringBuilder();
        for (int i = Math.max(0, samples.size() - 5); i < samples.size(); i++) {
            if (last.length() > 0) last.append(", ");
            last.append(String.format(Locale.US, "%.1f", samples.get(i).ms));
        }
        return t("قياسات محفوظة: ", "Saved measurements: ") + stats.count
                + " • " + t("متوسط ", "avg ")
                + String.format(Locale.US, "%.1f", stats.avgMs) + " ms"
                + " • min " + String.format(Locale.US, "%.1f", stats.minMs)
                + " • max " + String.format(Locale.US, "%.1f", stats.maxMs)
                + " • jitter " + String.format(Locale.US, "%.1f", stats.jitterMs)
                + " ms\n" + t("آخر قياسات: ", "Latest: ") + last + " ms";
    }

    private String currentGateway() {
        try {
            DhcpInfo dhcp = wifiManager == null ? null : wifiManager.getDhcpInfo();
            return dhcp == null ? "" : formatIp(dhcp.gateway);
        } catch (Exception e) {
            return "";
        }
    }

    private LinearLayout reconCard() {
        LinearLayout c = card();
        c.addView(text(t("استطلاع الشبكة المصرح بها وتقييم الثغرات",
                "Authorized network reconnaissance and vulnerability assessment"), 18, TEXT, true));
        c.addView(text(t("يفحص الشبكة المتصل بها حاليًا فقط: اكتشاف الأجهزة، المنافذ والخدمات المكشوفة، البوابة، وUPnP. فحص اتصال فقط دون إرسال بيانات للخدمات، ودون محاولات دخول أو تخمين كلمات مرور أو استغلال. يعمل على النطاقات الخاصة المحلية فقط.",
                "Checks only the network you are connected to: device discovery, exposed ports and services, the gateway, and UPnP. Connect-only checks: no data sent to services, no login attempts, no password guessing, no exploitation. Private local ranges only."), 13, MUTED, false));
        String gateway = gatewayIp();
        DhcpInfo dhcp = null;
        try { dhcp = wifiManager == null ? null : wifiManager.getDhcpInfo(); } catch (Exception ignored) {}
        final String ownIp = dhcp == null ? "" : formatIp(dhcp.ipAddress);
        final String netmask = dhcp == null ? "" : formatIp(dhcp.netmask);
        final String gw = gateway;
        final String dnsIp = dhcp == null ? "" : formatIp(dhcp.dns1);
        if (ownIp.isEmpty() || "0.0.0.0".equals(ownIp)) {
            c.addView(text(t("اتصل بشبكتك أولًا حتى يظهر عنوان الجهاز والبوابة.",
                    "Connect to your network first so the device address and gateway are known."), 14, WARN, false));
            return c;
        }
        c.addView(text(t("الجهاز", "Device") + ": " + ownIp + " • " + t("البوابة", "Gateway") + ": "
                + (gw.isEmpty() ? "—" : gw) + " • " + t("القناع", "Netmask") + ": " + netmask, 13, MUTED, false));
        int profile = prefs.getInt("recon_profile", 1);
        String profileName = profile == 0 ? t("سريع", "Quick")
                : profile == 2 ? t("موسّع", "Extended") : t("قياسي", "Standard");
        c.addView(text(t("النطاق المصرح به: الشبكة المتصل بها فقط", "Authorized scope: connected network only")
                + " • " + t("قائمة المنافذ", "Port list") + ": " + profileName
                + " (" + NetworkRecon.portsForProfile(profile).length + ")"
                + " • " + t("مهلة اتصال 300ms وحد تزامن 48", "300ms connect timeout, concurrency cap 48"),
                12, MUTED, false));
        Button cycleProfile = secondaryButton(t("تغيير قائمة المنافذ: ", "Change port list: ") + profileName);
        cycleProfile.setOnClickListener(v -> {
            int next = (prefs.getInt("recon_profile", 1) + 1) % 3;
            prefs.edit().putInt("recon_profile", next).apply();
            showTab(currentTab);
        });
        addSpace(c, 6);
        c.addView(cycleProfile);
        final EditText allowlistInput = new EditText(this);
        allowlistInput.setHint(t("قائمة أهداف مسموحة اختيارية: 192.168.1.1, 192.168.1.5 — فارغة يعني الشبكة كلها",
                "Optional target allowlist: 192.168.1.1, 192.168.1.5 — empty means whole LAN"));
        allowlistInput.setText(prefs.getString("recon_allowlist", ""));
        allowlistInput.setTextColor(TEXT);
        allowlistInput.setHintTextColor(MUTED);
        addSpace(c, 6);
        c.addView(allowlistInput);
        c.addView(text(t("عناوين خاصة فقط؛ أي عنوان عام يُحذف تلقائيًا ولا يُفحص أبدًا.",
                "Private addresses only; any public address is dropped automatically and never scanned."), 11, MUTED, false));
        final CheckBox confirm = new CheckBox(this);
        confirm.setText(t("أؤكد أن هذه شبكتي أو أن صاحبها صرح لي صراحةً بفحصها",
                "I confirm this is my network, or its owner explicitly authorized me to test it"));
        confirm.setTextColor(TEXT);
        confirm.setTextSize(14);
        c.addView(confirm);
        final Button start = primaryButton(reconRunning
                ? t("جارٍ الفحص… اضغط للإلغاء", "Scanning… tap to cancel")
                : t("بدء الاستطلاع المصرح به", "Start authorized reconnaissance"));
        start.setEnabled(reconRunning);
        confirm.setOnCheckedChangeListener((v, checked) -> start.setEnabled(checked || reconRunning));
        start.setOnClickListener(v -> {
            if (reconRunning) {
                if (reconScanner != null) reconScanner.cancel();
                return;
            }
            if (!confirm.isChecked()) return;
            prefs.edit().putString("recon_allowlist",
                    allowlistInput.getText().toString()).apply();
            startRecon(ownIp, netmask, gw, dnsIp);
        });
        addSpace(c, 8);
        c.addView(start);
        reconStatusView = text(reconStatus, 13, BLUE, false);
        if (Build.VERSION.SDK_INT >= 19) {
            reconStatusView.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        }
        c.addView(reconStatusView);
        String auditLog = prefs.getString("audit_log", "");
        if (auditLog != null && !auditLog.isEmpty()) {
            addSpace(c, 8);
            c.addView(text(t("سجل تدقيق الاختبارات النشطة", "Active-test audit log"), 15, TEXT, true));
            String[] lines = auditLog.split("\n");
            int from = Math.max(0, lines.length - 8);
            for (int i = from; i < lines.length; i++) {
                c.addView(text(lines[i], 11, MUTED, false));
            }
        }
        if (reconResult != null) {
            addSpace(c, 10);
            List<FindingEngine.Finding> reconFindings =
                    NetworkRecon.findingsFor(reconResult.hosts, false);
            int[] counts = FindingEngine.severityCounts(reconFindings);
            c.addView(text(t("النتيجة", "Result") + ": " + reconResult.subnet + " • "
                    + reconResult.hosts.size() + " " + t("جهاز يرد", "responding hosts") + " • "
                    + (reconResult.durationMs / 1000) + "s"
                    + (reconResult.cancelled ? " • " + t("أُلغي", "cancelled") : ""), 14, TEXT, true));
            c.addView(text(t("حرجة", "Critical") + ": " + counts[0] + " • "
                    + t("عالية", "High") + ": " + counts[1] + " • "
                    + t("متوسطة", "Medium") + ": " + counts[2] + " • "
                    + t("منخفضة", "Low") + ": " + counts[3]
                    + " • UPnP: " + (reconResult.upnpAnswered
                            ? t("يرد", "answers") : t("لا رد", "no answer")), 14, TEXT, false));
            TopologyView topology = new TopologyView(this);
            topology.setHosts(reconResult.hosts, TEXT, MUTED);
            topology.setContentDescription(t("خريطة شبكة: ", "Network map: ")
                    + reconResult.hosts.size()
                    + t(" جهاز يرد، البوابة في المنتصف", " responding hosts, gateway in the center"));
            c.addView(topology);
            c.addView(text(t("الخريطة: البوابة في المنتصف، جهازك بالأخضر، والأجهزة ذات المنافذ عالية الخطورة بالبرتقالي. الموضع لا يعني ترتيبًا فعليًا.",
                    "Map: gateway in the center, your device in green, hosts with high-risk ports in orange. Position is not physical layout."), 11, MUTED, false));
            if (!reconDeviceChanges.isEmpty()) {
                c.addView(text(reconDeviceChanges, 13, WARN, false));
            }
            if (dnsResult != null || httpResult != null || tlsResult != null) {
                c.addView(text(AuditChecks.reportSection(dnsResult, httpResult, tlsResult,
                        arabic, false).trim(), 12, MUTED, false));
            }
            int previous = prefs.getInt("recon_prev_risky", -1);
            int risky = counts[0] + counts[1] + counts[2];
            if (previous >= 0) {
                c.addView(text(t("إعادة الاختبار بعد الإصلاح — نتائج خطرة/متوسطة: ", "Retest after remediation — critical/high/medium findings: ")
                        + previous + " → " + risky, 13,
                        risky < previous ? GOOD : risky > previous ? DANGER : MUTED, risky != previous));
            }
            for (NetworkRecon.Host host : reconResult.hosts) {
                addSpace(c, 8);
                StringBuilder line = new StringBuilder(host.ip);
                if (host.gateway) line.append(" • ").append(t("البوابة", "gateway"));
                if (host.self) line.append(" • ").append(t("هذا الجهاز", "this device"));
                if (!host.mac.isEmpty()) {
                    line.append(" • ").append(host.mac).append(" • ").append(VendorDb.lookup(host.mac));
                }
                c.addView(text(line.toString(), 14, TEXT, true));
                if (host.openPorts.isEmpty()) {
                    c.addView(text(t("لا منافذ مكشوفة من القائمة المفحوصة.", "No exposed ports from the checked list."), 12, MUTED, false));
                } else {
                    StringBuilder ports = new StringBuilder();
                    for (int port : host.openPorts) {
                        if (ports.length() > 0) ports.append("، ");
                        ports.append(port).append("/").append(NetworkRecon.serviceName(port));
                    }
                    c.addView(text(ports.toString(), 12, MUTED, false));
                }
                for (java.util.Map.Entry<Integer, String> e : host.banners.entrySet()) {
                    c.addView(text("banner " + e.getKey() + ": " + e.getValue()
                            + (NetworkRecon.bannerConfirms(e.getKey(), e.getValue())
                                    ? t(" (تعريف مؤكد)", " (confirmed identification)")
                                    : t(" (غير مؤكد؛ التعريف تخمين بالمنفذ)", " (unconfirmed; port-based guess)")),
                            11, BLUE, false));
                }
                if (!host.ssdpServer.isEmpty()) {
                    c.addView(text("SSDP/UPnP: " + host.ssdpServer, 12, WARN, false));
                }
            }
            if (!reconFindings.isEmpty()) {
                addSpace(c, 10);
                c.addView(text(t("نتائج تقييم الثغرات", "Vulnerability assessment findings"), 16, TEXT, true));
                int shown = 0;
                for (FindingEngine.Finding f : reconFindings) {
                    if (shown++ >= 30) break;
                    addSpace(c, 8);
                    c.addView(text(f.severityLabel(arabic) + " — " + f.title(arabic), 14,
                            severityColor(f.severity), true));
                    c.addView(text(t("الدليل: ", "Evidence: ") + f.evidence, 12, MUTED, false));
                    c.addView(text(t("الإصلاح: ", "Remediation: ") + f.recommendation(arabic), 13, TEXT, false));
                    c.addView(text(t("مرجع: ", "Reference: ") + f.cveReference, 12, BLUE, false));
                    c.addView(text(t("الثقة: ", "Confidence: ") + f.confidence(arabic)
                            + " • " + t("الأثر: ", "Impact: ") + f.impact(arabic), 12, MUTED, false));
                }
            }
            addSpace(c, 8);
            Button exportJson = secondaryButton(t("تصدير نتائج الاستطلاع JSON", "Export reconnaissance JSON"));
            exportJson.setOnClickListener(v -> new AlertDialog.Builder(this)
                    .setTitle(t("تصدير JSON", "Export JSON"))
                    .setMessage(t("الكامل يحتوي عناوين الأجهزة والبانر. المخفي يحجب العناوين وهو الأنسب للمشاركة العامة.",
                            "Full contains host addresses and banners. Redacted hides addresses and is safer for public sharing."))
                    .setPositiveButton(t("مخفي (موصى به)", "Redacted (recommended)"), (d, w) ->
                            shareText(NetworkRecon.toJson(reconResult,
                                    NetworkRecon.findingsFor(reconResult.hosts, true),
                                    new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).format(new Date()), true)))
                    .setNeutralButton(t("كامل", "Full"), (d, w) ->
                            shareText(NetworkRecon.toJson(reconResult,
                                    NetworkRecon.findingsFor(reconResult.hosts, false),
                                    new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).format(new Date()), false)))
                    .setNegativeButton(t("إلغاء", "Cancel"), null)
                    .show());
            c.addView(exportJson);
            addSpace(c, 8);
            c.addView(text(t("بعد إصلاح الإعدادات، أعد الاستطلاع هنا للتحقق أن النتائج اختفت؛ المقارنة أعلاه تحفظ نتيجة الفحص السابق.",
                    "After fixing settings, run reconnaissance again here to verify findings are gone; the comparison above keeps the previous result."), 12, MUTED, false));
        }
        return c;
    }

    private void appendAudit(String action, String scope) {
        String stamp = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(new Date());
        String line = NetworkRecon.auditLine(stamp, action, scope);
        String existing = prefs.getString("audit_log", "");
        String combined = (existing == null || existing.isEmpty() ? "" : existing + "\n") + line;
        String[] lines = combined.split("\n");
        if (lines.length > 50) {
            StringBuilder trimmed = new StringBuilder();
            for (int i = lines.length - 50; i < lines.length; i++) {
                if (trimmed.length() > 0) trimmed.append("\n");
                trimmed.append(lines[i]);
            }
            combined = trimmed.toString();
        }
        prefs.edit().putString("audit_log", combined).apply();
    }

    private void startRecon(String ownIp, String netmask, String gateway, String dnsIp) {
        if (NetworkRecon.hostsInSubnet(NetworkRecon.parseIp(ownIp),
                NetworkRecon.parseIp(netmask)).isEmpty()) {
            Toast.makeText(this, t("النطاق غير خاص أو أكبر من الحد الآمن؛ لن يتم الفحص.",
                    "Range is not private or is larger than the safe cap; not scanning."),
                    Toast.LENGTH_LONG).show();
            return;
        }
        reconRunning = true;
        reconStatus = t("جارٍ اكتشاف الأجهزة…", "Discovering devices…");
        final NetworkRecon.Scanner scanner = new NetworkRecon.Scanner();
        reconScanner = scanner;
        showTab(currentTab);
        WifiManager.MulticastLock lock = null;
        try {
            if (wifiManager != null) {
                lock = wifiManager.createMulticastLock("wifi-auditor-ssdp");
                lock.setReferenceCounted(false);
                lock.acquire();
            }
        } catch (Exception ignored) {}
        final WifiManager.MulticastLock heldLock = lock;
        new Thread(() -> {
            final int[] ports = NetworkRecon.portsForProfile(prefs.getInt("recon_profile", 1));
            java.util.Set<String> allowlist = NetworkRecon.parseAllowlist(
                    prefs.getString("recon_allowlist", ""));
            appendAudit("recon-start", allowlist.isEmpty() ? "connected-LAN"
                    : "allowlist=" + allowlist);
            NetworkRecon.Result result = scanner.scan(ownIp, netmask, gateway, ports, true, allowlist,
                    (phase, done, total) -> handler.post(() -> {
                        reconStatus = ("discovery".equals(phase)
                                ? t("اكتشاف الأجهزة", "Discovering devices")
                                : "services".equals(phase)
                                        ? t("فحص المنافذ والخدمات", "Checking ports and services")
                                        : t("فحص UPnP", "Checking UPnP"))
                                + ": " + done + "/" + total;
                        if (reconStatusView != null) reconStatusView.setText(reconStatus);
                    }));
            // Router checks under the same authorization: DNS, HTTP headers, TLS.
            AuditChecks.DnsResult dns = AuditChecks.checkDns(dnsIp, "example.com");
            // NXDOMAIN probe to the configured resolver only (same authorization):
            // a name that cannot exist must return NXDOMAIN, not an address.
            AuditChecks.DnsResult dnsNx = AuditChecks.checkDns(dnsIp,
                    "nonexistent-wifi-auditor-check.example.com");
            AuditChecks.HttpResult http = null;
            AuditChecks.TlsResult tls = null;
            for (NetworkRecon.Host host : result.hosts) {
                if (!host.gateway) continue;
                if (host.openPorts.contains(80)) http = AuditChecks.checkHttp(host.ip, 80);
                else if (host.openPorts.contains(8080)) http = AuditChecks.checkHttp(host.ip, 8080);
                if (host.openPorts.contains(443)) tls = AuditChecks.checkTls(host.ip, 443);
                else if (host.openPorts.contains(8443)) tls = AuditChecks.checkTls(host.ip, 8443);
            }
            final AuditChecks.DnsResult dnsFinal = dns;
            final AuditChecks.DnsResult dnsNxFinal = dnsNx;
            final AuditChecks.HttpResult httpFinal = http;
            final AuditChecks.TlsResult tlsFinal = tls;
            handler.post(() -> {
                dnsResult = dnsFinal;
                dnsNxResult = dnsNxFinal;
                httpResult = httpFinal;
                tlsResult = tlsFinal;
                java.util.Set<String> previousKeys = new java.util.HashSet<>();
                String stored = prefs.getString("known_devices", "");
                if (stored != null && !stored.isEmpty()) {
                    for (String key : stored.split(",")) previousKeys.add(key);
                }
                if (!previousKeys.isEmpty()) {
                    java.util.List<java.util.List<String>> diff =
                            NetworkRecon.deviceDiff(previousKeys, result.hosts);
                    reconDeviceChanges = t("أجهزة جديدة منذ آخر استطلاع: ", "New devices since last reconnaissance: ")
                            + diff.get(0).size()
                            + " • " + t("أجهزة مختفية: ", "Missing devices: ") + diff.get(1).size()
                            + (diff.get(0).isEmpty() ? "" : "\n" + diff.get(0))
                            + (diff.get(1).isEmpty() ? "" : "\n" + diff.get(1));
                } else {
                    reconDeviceChanges = t("حُفظت قائمة الأجهزة الحالية للمقارنة في الاستطلاع القادم.",
                            "Current device list saved for comparison on the next reconnaissance.");
                }
                StringBuilder keys = new StringBuilder();
                for (NetworkRecon.Host host : result.hosts) {
                    if (keys.length() > 0) keys.append(",");
                    keys.append(NetworkRecon.deviceKey(host));
                }
                prefs.edit().putString("known_devices", keys.toString()).apply();
                if (heldLock != null) {
                    try { heldLock.release(); } catch (Exception ignored) {}
                }
                int[] counts = FindingEngine.severityCounts(
                        NetworkRecon.findingsFor(result.hosts, false));
                if (reconResult != null) {
                    int[] prev = FindingEngine.severityCounts(
                            NetworkRecon.findingsFor(reconResult.hosts, false));
                    prefs.edit().putInt("recon_prev_risky", prev[0] + prev[1] + prev[2]).apply();
                }
                reconResult = result;
                appendAudit(result.cancelled ? "recon-cancelled" : "recon-complete",
                        result.subnet + " hosts=" + result.hosts.size()
                                + (result.allowlistApplied ? " allowlist" : ""));
                reconRunning = false;
                reconScanner = null;
                reconStatus = t("اكتمل الاستطلاع المصرح به.", "Authorized reconnaissance complete.");
                String history = prefs.getString("scan_history", "");
                String entry = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date())
                        + " recon " + result.subnet + " hosts=" + result.hosts.size()
                        + " C/H/M/L=" + counts[0] + "/" + counts[1] + "/" + counts[2] + "/" + counts[3];
                prefs.edit().putString("scan_history",
                        (history == null || history.isEmpty() ? "" : history + "\n") + entry).apply();
                if (currentTab == UiModel.TAB_DEVICES || currentTab == UiModel.TAB_ANALYZE) showTab(currentTab);
            });
        }).start();
    }

    private LinearLayout connectionCard() {
        LinearLayout c = card();
        c.addView(text(t("الاتصال الحالي وتشخيص البوابة", "Current connection and gateway"), 18, TEXT, true));
        try {
            WifiInfo info = wifiManager == null ? null : wifiManager.getConnectionInfo();
            DhcpInfo dhcp = wifiManager == null ? null : wifiManager.getDhcpInfo();
            if (info == null || info.getNetworkId() == -1) {
                c.addView(text(t("غير متصل بشبكة واي فاي حاليًا أو لا تتوفر معلومات الاتصال.",
                        "Not currently connected to Wi-Fi, or connection details are unavailable."), 14, MUTED, false));
            } else {
                String ssid = info.getSSID() == null ? "—" : info.getSSID().replace("\"", "");
                c.addView(text("SSID: " + ssid, 14, TEXT, true));
                c.addView(text("BSSID: " + (info.getBSSID() == null ? "—" : info.getBSSID()), 13, MUTED, false));
                c.addView(text(t("الإشارة", "Signal") + ": " + info.getRssi() + " dBm • "
                        + t("سرعة الرابط", "Link speed") + ": " + info.getLinkSpeed() + " Mbps • "
                        + info.getFrequency() + " MHz", 13, MUTED, false));
                if (dhcp != null) {
                    c.addView(text("IP: " + formatIp(dhcp.ipAddress)
                            + " • " + t("البوابة", "Gateway") + ": " + formatIp(dhcp.gateway), 13, MUTED, false));
                    c.addView(text("DNS: " + formatIp(dhcp.dns1)
                            + (dhcp.dns2 != 0 ? ", " + formatIp(dhcp.dns2) : ""), 13, MUTED, false));
                }
                ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
                if (cm != null && Build.VERSION.SDK_INT >= 23) {
                    Network network = cm.getActiveNetwork();
                    LinkProperties lp = network == null ? null : cm.getLinkProperties(network);
                    if (lp != null && !lp.getLinkAddresses().isEmpty()) {
                        StringBuilder ips = new StringBuilder();
                        for (LinkAddress la : lp.getLinkAddresses()) {
                            if (ips.length() > 0) ips.append(", ");
                            ips.append(la.getAddress().getHostAddress());
                        }
                        c.addView(text(t("عناوين الجهاز", "Device addresses") + ": " + ips, 12, MUTED, false));
                        java.util.List<String> ipv6 = new ArrayList<>();
                        for (LinkAddress la : lp.getLinkAddresses()) {
                            String host = la.getAddress().getHostAddress();
                            if (host != null && host.contains(":")) ipv6.add(host);
                        }
                        if (!ipv6.isEmpty()) {
                            StringBuilder kinds = new StringBuilder();
                            for (String address : ipv6) {
                                if (kinds.length() > 0) kinds.append("، ");
                                kinds.append(NetworkRecon.classifyIpv6(address));
                            }
                            c.addView(text("IPv6: " + kinds, 12, MUTED, false));
                            if (NetworkRecon.hasGlobalIpv6(ipv6)) {
                                c.addView(text(t("يوجد عنوان IPv6 عام: الجهاز قد يكون قابلًا للوصول عبر IPv6 إن لم يمنعه جدار الراوتر الناري. تأكد أن جدار IPv6 مفعّل في الراوتر، ولا تعتمد على NAT وحده.",
                                        "A global IPv6 address is present: the device may be reachable over IPv6 unless the router firewall blocks it. Make sure the router IPv6 firewall is on; do not rely on NAT alone."), 12, WARN, false));
                            } else {
                                c.addView(text(t("عناوين IPv6 محلية فقط (link-local/ULA)، لا عنوان عام ظاهر.",
                                        "IPv6 addresses are local only (link-local/ULA); no global address visible."), 12, GOOD, false));
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            c.addView(text(t("تعذر قراءة معلومات الاتصال؛ تحقق من الإذن.",
                    "Could not read connection details; check permission."), 14, WARN, false));
        }
        String gateway = gatewayIp();
        if (!gateway.isEmpty()) {
            addSpace(c, 10);
            Button openRouter = secondaryButton(t("فتح صفحة إدارة الراوتر", "Open router admin page"));
            openRouter.setOnClickListener(v -> new AlertDialog.Builder(this)
                    .setTitle(t("صفحة إدارة الراوتر", "Router admin page"))
                    .setMessage(t("سيفتح المتصفح عنوان بوابة شبكتك الحالية. تابع فقط إذا كانت الشبكة ملكك أو لديك إذن بإدارتها، ولا تدخل كلمة مرور الإدارة في صفحات غير موثوقة.",
                            "Your browser will open the current network gateway. Continue only if you own this network or are authorized to administer it, and never enter the admin password on an untrusted page."))
                    .setPositiveButton(t("فتح", "Open"), (d, w) -> {
                        try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("http://" + gateway))); }
                        catch (Exception ignored) {}
                    })
                    .setNegativeButton(t("إلغاء", "Cancel"), null)
                    .show());
            c.addView(openRouter);
        }
        return c;
    }

    private List<AdvancedAudit.NetworkInfo> networkInfos() {
        List<AdvancedAudit.NetworkInfo> out = new ArrayList<>();
        for (ScanResult r : results) {
            AuditEngine.Result a = AuditEngine.analyze(r.capabilities);
            out.add(new AdvancedAudit.NetworkInfo(r.SSID == null ? "" : r.SSID, r.BSSID, VendorDb.lookup(r.BSSID),
                    a.security, a.score, AuditEngine.band(r.frequency),
                    AuditEngine.channelFromFrequency(r.frequency), r.frequency, r.level));
        }
        return out;
    }

    private List<AdvancedAudit.NetworkInfo> redactedInfos() {
        List<AdvancedAudit.NetworkInfo> out = new ArrayList<>();
        for (AdvancedAudit.NetworkInfo n : networkInfos()) {
            out.add(new AdvancedAudit.NetworkInfo("[SSID hidden]", "[BSSID hidden]", n.vendor,
                    n.security, n.score, n.band, n.channel, n.frequency, n.signal));
        }
        return out;
    }

    private void showExportOptions(final boolean json) {
        new AlertDialog.Builder(this)
                .setTitle(json ? "JSON" : "CSV")
                .setMessage(t("التصدير الكامل يحتوي SSID وBSSID وقد يدل على الموقع. النسخة المخفية أنسب للمشاركة العامة.",
                        "Full export contains SSIDs and BSSIDs and can indicate location. The redacted version is safer for public sharing."))
                .setPositiveButton(t("مخفي (موصى به)", "Redacted (recommended)"), (d, w) -> shareText(json
                        ? AdvancedAudit.toJson(redactedInfos(), new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).format(new Date()))
                        : AdvancedAudit.toCsv(redactedInfos())))
                .setNeutralButton(t("كامل", "Full"), (d, w) -> shareText(json
                        ? AdvancedAudit.toJson(networkInfos(), new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss", Locale.US).format(new Date()))
                        : AdvancedAudit.toCsv(networkInfos())))
                .setNegativeButton(t("إلغاء", "Cancel"), null)
                .show();
    }

    private void saveSnapshot() {
        if (results.isEmpty()) {
            Toast.makeText(this, t("افحص أولًا قبل حفظ لقطة.", "Scan first before saving a snapshot."), Toast.LENGTH_SHORT).show();
            return;
        }
        prefs.edit()
                .putString("snapshot_bssids", AdvancedAudit.joinBssids(networkInfos()))
                .putString("snapshot_time", new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date()))
                .apply();
        int total = 0, risky = 0;
        for (ScanResult r : results) {
            AuditEngine.Result a = AuditEngine.analyze(r.capabilities);
            total += a.score;
            if (a.risky()) risky++;
        }
        String entry = new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date())
                + " • " + results.size() + " AP • avg " + Math.round((float) total / results.size())
                + "/100 • risks " + risky + " • ch " + best24Channel();
        String old = prefs.getString("scan_history", "");
        String history = entry + (old == null || old.isEmpty() ? "" : "\n" + old);
        String[] lines = history.split("\n");
        StringBuilder trimmed = new StringBuilder();
        for (int i = 0; i < Math.min(20, lines.length); i++) {
            if (i > 0) trimmed.append("\n");
            trimmed.append(lines[i]);
        }
        prefs.edit().putString("scan_history", trimmed.toString()).apply();
        Toast.makeText(this, t("تم حفظ اللقطة على الجهاز.", "Snapshot saved on this device."), Toast.LENGTH_SHORT).show();
    }

    private void monitorNetwork(final ScanResult target) {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(20), dp(12), dp(20), dp(4));
        final TextView value = text("", 18, TEXT, true);
        final ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(70);
        box.addView(value);
        box.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(18)));
        final LinearLayout chartBox = new LinearLayout(this);
        chartBox.setOrientation(LinearLayout.VERTICAL);
        box.addView(chartBox);
        box.addView(text(t("يُحدّث من نتائج أندرويد المتاحة؛ قد يحدّ النظام تكرار الفحص. امشِ ببطء وراقب الاتجاه، لا رقمًا واحدًا.",
                "Updates from Android's available results; the system may throttle scans. Walk slowly and watch the trend, not one number."), 13, MUTED, false));
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(ssid(target))
                .setView(box)
                .setNegativeButton(t("إيقاف", "Stop"), null)
                .create();
        final int[] stats = {Integer.MAX_VALUE, Integer.MIN_VALUE, 0, 0};
        final List<Float> points = new ArrayList<>();
        final Runnable[] updater = new Runnable[1];
        updater[0] = () -> {
            int level = target.level;
            try {
                if (wifiManager != null && wifiManager.getConnectionInfo() != null
                        && target.BSSID.equalsIgnoreCase(wifiManager.getConnectionInfo().getBSSID())) {
                    level = wifiManager.getConnectionInfo().getRssi();
                } else if (wifiManager != null && hasPermission()) {
                    List<ScanResult> fresh = wifiManager.getScanResults();
                    if (fresh != null) {
                        for (ScanResult r : fresh) {
                            if (target.BSSID.equalsIgnoreCase(r.BSSID)) { level = r.level; break; }
                        }
                    }
                }
            } catch (Exception ignored) {}
            stats[0] = Math.min(stats[0], level);
            stats[1] = Math.max(stats[1], level);
            stats[2] += level;
            stats[3]++;
            value.setText(level + " dBm • " + AuditEngine.signalLabel(level, arabic)
                    + "\n" + t("الأدنى", "Min") + " " + stats[0]
                    + " • " + t("الأعلى", "Max") + " " + stats[1]
                    + " • " + t("المتوسط", "Avg") + " " + Math.round((float) stats[2] / stats[3])
                    + " • " + t("العينات", "Samples") + " " + stats[3]);
            bar.setProgress(Math.max(0, Math.min(70, level + 100)));
            points.add((float) level);
            if (points.size() > 60) points.remove(0);
            chartBox.removeAllViews();
            chartBox.addView(new ChartView(this, new ArrayList<>(points), ACCENT, TEXT,
                    t("رسم اتجاه قوة الإشارة", "Signal strength trend chart")));
            handler.postDelayed(updater[0], 2000);
        };
        dialog.setOnDismissListener(d -> handler.removeCallbacks(updater[0]));
        dialog.show();
        updater[0].run();
    }

    private void addLoadBar(LinearLayout parent, String label, double fraction, String value) {
        addSpace(parent, 8);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.addView(text(label, 14, TEXT, true),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1));
        row.addView(text(value, 13, MUTED, false));
        parent.addView(row);
        ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(1000);
        bar.setProgress((int) Math.round(Math.max(0, Math.min(1, fraction)) * 1000));
        bar.setContentDescription(label + ": " + value);
        parent.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(14)));
    }

    /** Devices (v4.6.0): who is on my network, in one place. */
    private void showDevicesTab() {
        LinearLayout intro = card();
        intro.addView(text(t("الأجهزة المتصلة بشبكتك", "Devices on your network"), 21, TEXT, true));
        addSpace(intro, 4);
        intro.addView(text(t("شوف مين متصل بشبكتك، وتأكد إنك عارف كل جهاز. الفحص النشط بيشتغل بس على شبكتك وبعد تأكيدك إنها شبكتك أو معاك إذن.",
                "See who is on your network and make sure you know every device. Active checks run only on your own network, after you confirm it is yours or you have permission."), 14, MUTED, false));
        content.addView(intro);
        content.addView(tagged(connectionCard(), "connection"));
        content.addView(tagged(reconCard(), "recon"));
        content.addView(tagged(deviceFingerprintCard(), "device-fingerprint"));
    }

    private Button toolRow(String title, String desc, Runnable action) {
        Button b = secondaryButton(title + "\n" + desc);
        b.setGravity(Gravity.START | Gravity.CENTER_VERTICAL);
        b.setTextSize(15);
        b.setContentDescription(title + ". " + desc);
        b.setOnClickListener(v -> action.run());
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(0, 0, 0, dp(10));
        b.setLayoutParams(lp);
        b.setMinHeight(dp(UiModel.touchTargetDp(68)));
        return b;
    }

    /** Tools (v4.6.0): one clear list, each row opens the real tool. */
    private void showToolsTab() {
        LinearLayout intro = card();
        intro.addView(text(t("الأدوات", "Tools"), 21, TEXT, true));
        addSpace(intro, 4);
        intro.addView(text(t("اختار أداة واحدة واشتغل عليها. كل أداة بتشرح نفسها بكلام بسيط أول ما تفتحها.",
                "Pick one tool and work on it. Each tool explains itself in plain words when you open it."), 14, MUTED, false));
        content.addView(intro);
        content.addView(toolRow(t("قياس التغطية في البيت", "Measure coverage at home"),
                t("امشِ في المكان وسجّل قوة الإشارة في كل أوضة", "Walk around and record signal strength in each room"),
                () -> goTab(UiModel.TAB_SURVEY)));
        content.addView(toolRow(t("كلمة المرور وQR", "Password and QR"),
                t("اختبر قوة كلمة مرورك واعمل QR لشبكتك", "Test your password strength and make a QR code for your network"),
                () -> goTab(UiModel.TAB_PASSWORD)));
        content.addView(toolRow(t("تحصين الراوتر والتقارير", "Router hardening and reports"),
                t("قائمة خطوات بسيطة + تقارير ونسخة احتياطية", "A simple step-by-step checklist, plus reports and backup"),
                () -> goTab(UiModel.TAB_HARDEN)));
        content.addView(toolRow(t("أدوات الشبكة المتقدمة", "Advanced network tools"),
                t("Ping وDNS وفحص منافذ لجهاز واحد بإذنك", "Ping, DNS and single-host port checks with your permission"),
                () -> { analyzeExpanded = true; currentTab = UiModel.TAB_ANALYZE;
                        savedScrollY = 0; pendingAnchor = "admin-tools"; buildShell(); }));
    }

    /** More (v4.6.0): mode, language, theme, screens, history, privacy. */
    private void showMoreTab() {
        LinearLayout mode = card();
        mode.addView(text(t("طريقة العرض", "Display mode"), 18, TEXT, true));
        addSpace(mode, 4);
        mode.addView(text(proMode
                ? t("الوضع الاحترافي: كل التفاصيل والأدوات ظاهرة.", "Pro mode: all detail and tools are shown.")
                : t("الوضع البسيط: نتيجة واضحة وأهم الخطوات، والتفاصيل عند الطلب.",
                        "Simple mode: a clear verdict and top steps; detail on demand."), 14, MUTED, false));
        addSpace(mode, 10);
        mode.addView(modeToggleRow());
        content.addView(mode);

        LinearLayout settings = card();
        settings.addView(text(t("الإعدادات", "Settings"), 18, TEXT, true));
        addSpace(settings, 8);
        Button language = secondaryButton(arabic ? "Switch to English" : "التبديل إلى العربية");
        language.setOnClickListener(v -> {
            arabic = !arabic;
            prefs.edit().putBoolean("arabic", arabic).apply();
            buildShell();
        });
        settings.addView(language, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        addSpace(settings, 8);
        Button theme = secondaryButton(lightTheme
                ? t("الوضع الداكن", "Dark theme") : t("الوضع الفاتح", "Light theme"));
        theme.setOnClickListener(v -> {
            lightTheme = !lightTheme;
            prefs.edit().putBoolean("light_theme", lightTheme).apply();
            applyPalette();
            buildShell();
        });
        settings.addView(theme, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        addSpace(settings, 8);
        Button appSettings = secondaryButton(t("إعدادات التطبيق والأذونات", "App settings and permissions"));
        appSettings.setOnClickListener(v -> openAppSettings());
        settings.addView(appSettings, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        content.addView(tagged(settings, "settings"));

        content.addView(screensHubCard());
        content.addView(tagged(historyCard(), "history"));

        content.addView(tagged(monitoringCard(), "monitoring-alerts"));

        LinearLayout privacy = card();
        privacy.addView(text(t("الخصوصية باختصار", "Privacy in short"), 18, TEXT, true));
        addSpace(privacy, 4);
        privacy.addView(text(t("كل حاجة بتتحلل على جهازك. مفيش حساب ومفيش إرسال تلقائي، وكلمة مرور الواي فاي مبتتحفظش. البيانات بتخرج من الجهاز بس لو إنت نسختها أو شاركتها بنفسك.",
                "Everything is analyzed on your device. No account, no automatic sending, and your Wi-Fi password is never stored. Data leaves the device only if you copy or share it yourself."), 14, MUTED, false));
        addSpace(privacy, 10);
        privacy.addView(text(t("إيه المحفوظ على جهازك؟", "What is stored on your device?"), 15, TEXT, true));
        addSpace(privacy, 4);
        privacy.addView(text(DataTrust.dashboardText(prefs.getAll(), arabic), 13, MUTED, false));
        addSpace(privacy, 10);
        privacy.addView(text(t("ليه التطبيق بيطلب الأذونات دي؟", "Why does the app ask for these permissions?"), 15, TEXT, true));
        addSpace(privacy, 4);
        privacy.addView(text(DataTrust.permissionText(arabic), 12, MUTED, false));
        addSpace(privacy, 12);
        Button exportData = secondaryButton(t("تصدير كل بياناتي (نسخة احتياطية)", "Export all my data (backup)"));
        exportData.setOnClickListener(v -> shareBackup());
        privacy.addView(exportData, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        addSpace(privacy, 8);
        Button errorLog = secondaryButton(t("سجل الأخطاء المحلي", "Local error log"));
        errorLog.setOnClickListener(v -> showErrorLog());
        privacy.addView(errorLog, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        addSpace(privacy, 8);
        Button deleteData = secondaryButton(t("حذف كل بياناتي من الجهاز", "Delete all my data from this device"));
        deleteData.setOnClickListener(v -> confirmDeleteAllData());
        privacy.addView(deleteData, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        content.addView(tagged(privacy, "privacy"));
    }



    /** Monitoring & alerts card (v4.9.0, parity stage 17): one clear
     *  on/off action, plain-language status, detail on demand. */
    private LinearLayout monitoringCard() {
        LinearLayout c = card();
        boolean enabled = prefs.getBoolean("monitor_enabled", false);
        int interval = Monitoring.normalizeInterval(
                prefs.getInt("monitor_interval_min", 60));
        c.addView(text(t("المراقبة والتنبيهات", "Monitoring & alerts"), 18, TEXT, true));
        addSpace(c, 4);
        c.addView(text(t("لو فعّلتها، التطبيق هيتحقق كل فترة من آخر نتائج فحص عند أندرويد وينبهك لو لاحظ شبكة مارقة محتملة، أو انخفاض أمان شبكة معروفة، أو شبكة مفتوحة جديدة، أو هبوط درجة الأمان. كل حاجة على جهازك، ومفيش اكتشاف أجهزة صامت في الخلفية. أندرويد بيحدّ من الفحص في الخلفية، فالفحص بيقرأ أحدث نتائج محفوظة عنده.",
                "When enabled, the app periodically checks the latest scan results Android holds and alerts you about a possible rogue AP, a known network's security dropping, a new open network, or a security-score drop. Everything stays on your device, and no silent background device discovery runs. Android limits background scans, so checks read its most recent cached results."),
                14, MUTED, false));
        addSpace(c, 8);
        String lastCheck = prefs.getString("monitor_last_check", "");
        c.addView(text(enabled
                ? t("المراقبة شغالة — ", "Monitoring is on — ")
                        + Monitoring.intervalLabel(interval, arabic)
                        + (lastCheck.isEmpty()
                            ? t("، ولسه مفيش فحص اتعمل.", ", no check has run yet.")
                            : t("، آخر فحص: ", ", last check: ") + lastCheck)
                        + t(". ساعات الهدوء ١١ بالليل–٧ الصبح: التنبيهات تتسجل من غير إشعار.",
                            ". Quiet hours 23:00-07:00: alerts are recorded without a notification.")
                : t("المراقبة مقفولة. فعّلها بس لو عايز تنبيهات.",
                        "Monitoring is off. Turn it on only if you want alerts."),
                14, enabled ? GOOD : MUTED, enabled));
        addSpace(c, 10);
        Button toggle = enabled
                ? secondaryButton(t("إيقاف المراقبة", "Turn monitoring off"))
                : primaryButton(t("تشغيل المراقبة والتنبيهات", "Turn on monitoring & alerts"));
        toggle.setOnClickListener(v -> {
            if (enabled) {
                prefs.edit().putBoolean("monitor_enabled", false).apply();
                MonitorReceiver.cancel(this);
                Toast.makeText(this, t("اتوقفت المراقبة.", "Monitoring turned off."),
                        Toast.LENGTH_SHORT).show();
            } else {
                if (android.os.Build.VERSION.SDK_INT >= 33) {
                    requestPermissions(new String[]{
                            "android.permission.POST_NOTIFICATIONS"}, 4903);
                }
                StringBuilder ssids = new StringBuilder();
                for (WirelessIntel.Bss b : wirelessBssList()) {
                    if (b.ssid != null && !b.ssid.isEmpty()) {
                        if (ssids.length() > 0) ssids.append('\n');
                        ssids.append(b.ssid);
                    }
                }
                prefs.edit().putBoolean("monitor_enabled", true)
                        .putString("monitor_known_ssids", ssids.toString())
                        .apply();
                MonitorReceiver.schedule(this);
                Toast.makeText(this, t("المراقبة اشتغلت. أول فحص بعد الفترة المختارة، أو اضغط «افحص دلوقتي».",
                        "Monitoring is on. First check after the chosen interval, or tap Check now."),
                        Toast.LENGTH_LONG).show();
            }
            buildShell();
        });
        c.addView(toggle, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        if (enabled) {
            addSpace(c, 8);
            Button intervalButton = secondaryButton(
                    t("فترة الفحص: ", "Check interval: ")
                            + Monitoring.intervalLabel(interval, arabic)
                            + t(" (اضغط للتغيير)", " (tap to change)"));
            intervalButton.setOnClickListener(v -> {
                int[] options = Monitoring.INTERVALS_MINUTES;
                int next = options[0];
                for (int i = 0; i < options.length; i++) {
                    if (options[i] == interval) {
                        next = options[(i + 1) % options.length];
                        break;
                    }
                }
                prefs.edit().putInt("monitor_interval_min", next).apply();
                MonitorReceiver.schedule(this);
                buildShell();
            });
            c.addView(intervalButton, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
            addSpace(c, 8);
            Button checkNow = secondaryButton(t("افحص دلوقتي", "Check now"));
            checkNow.setOnClickListener(v -> {
                java.util.List<Monitoring.Alert> fresh =
                        MonitorReceiver.runCheck(this, prefs);
                new AlertDialog.Builder(this)
                        .setTitle(t("نتيجة الفحص", "Check result"))
                        .setMessage(fresh.isEmpty()
                                ? t("مفيش حاجة جديدة تستحق التنبيه.", "Nothing new worth alerting about.")
                                : Monitoring.summaryText(fresh, arabic))
                        .setPositiveButton(t("تمام", "OK"), null)
                        .show();
                buildShell();
            });
            c.addView(checkNow, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        }
        addSpace(c, 8);
        Button history = secondaryButton(t("سجل التنبيهات", "Alert history"));
        history.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(t("سجل التنبيهات", "Alert history"))
                .setMessage(Monitoring.historyText(
                        prefs.getString("monitor_history", ""), arabic))
                .setPositiveButton(t("تمام", "OK"), null)
                .setNeutralButton(t("مسح السجل", "Clear history"), (d, w) -> {
                    prefs.edit().remove("monitor_history").apply();
                    buildShell();
                })
                .show());
        c.addView(history, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(UiModel.touchTargetDp(52))));
        return c;
    }

    /** Local error-log viewer (v4.8.0): view or clear, never sent. */
    private void showErrorLog() {
        new AlertDialog.Builder(this)
                .setTitle(t("سجل الأخطاء المحلي", "Local error log"))
                .setMessage(DataTrust.errorLogText(prefs.getString("error_log", ""), arabic))
                .setPositiveButton(t("تمام", "OK"), null)
                .setNeutralButton(t("مسح السجل", "Clear log"), (d, w) -> {
                    prefs.edit().remove("error_log").apply();
                    Toast.makeText(this, t("اتمسح سجل الأخطاء.", "Error log cleared."),
                            Toast.LENGTH_SHORT).show();
                    buildShell();
                })
                .show();
    }

    /** Delete-all-data (v4.8.0): explicit confirmation, clears every
     *  stored preference, then returns the UI to first-run defaults. */
    private void confirmDeleteAllData() {
        new AlertDialog.Builder(this)
                .setTitle(t("حذف كل بياناتي؟", "Delete all my data?"))
                .setMessage(t("هيتمسح كل اللي التطبيق حافظه على الجهاز: الإعدادات، سجل الفحص، الأجهزة المعروفة، مسح التغطية، خطوط الأساس وسجل الأخطاء. مش هتقدر ترجعها إلا لو عندك نسخة احتياطية صدّرتها قبل كده.",
                        "Everything the app stored on this device will be deleted: settings, scan history, known devices, coverage survey, baselines and the error log. This cannot be undone unless you exported a backup first."))
                .setPositiveButton(t("احذف الكل", "Delete everything"), (d, w) -> {
                    MonitorReceiver.cancel(this);
                    prefs.edit().clear().apply();
                    proMode = false;
                    lightTheme = false;
                    sortMode = 0;
                    reconResult = null;
                    applyPalette();
                    buildShell();
                    Toast.makeText(this, t("اتمسحت كل بياناتك من الجهاز.", "All your data was deleted from this device."),
                            Toast.LENGTH_LONG).show();
                })
                .setNegativeButton(t("إلغاء", "Cancel"), null)
                .show();
    }

    private void showSurveyTab() {
        LinearLayout intro = card();
        intro.addView(text(t("مسح موقعي احترافي", "Professional site survey"), 20, TEXT, true));
        intro.addView(text(t("امشِ في المكان، سمِّ كل موقع، ثم سجّل عينة من أحدث فحص. يحسب التطبيق متوسط التغطية وأضعف وأقوى إشارة لكل موقع ويصدّر CSV. كل البيانات على الجهاز.",
                "Walk the site, name each location, then record a sample from the latest scan. The app calculates average, weakest, and strongest coverage per location and exports CSV. All data stays on-device."), 14, MUTED, false));
        content.addView(tagged(intro, "monitoring"));

        LinearLayout record = card();
        record.addView(text(t("تسجيل عينة", "Record a sample"), 18, TEXT, true));
        EditText location = new EditText(this);
        location.setHint(t("اسم الموقع: غرفة المعيشة، المكتب، الطابق الثاني…",
                "Location name: living room, office, second floor…"));
        location.setTextColor(TEXT);
        location.setHintTextColor(MUTED);
        location.setSingleLine(true);
        location.setPadding(dp(14), dp(10), dp(14), dp(10));
        location.setBackground(rounded(PANEL_2, Color.rgb(45, 91, 122), 14));
        location.setLayoutParams(new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(54)));
        location.setText(prefs.getString("survey_location", ""));
        record.addView(location);
        addSpace(record, 10);
        Button scanAndRecord = primaryButton(t("فحص وتسجيل هذا الموقع", "Scan and record this location"));
        scanAndRecord.setOnClickListener(v -> {
            String name = location.getText().toString().trim();
            if (name.isEmpty()) name = t("موقع بدون اسم", "Unnamed location");
            prefs.edit().putString("survey_location", name).apply();
            pendingSurveyLocation = name;
            startScan();
        });
        record.addView(scanAndRecord);
        addSpace(record, 8);
        Button recordLatest = secondaryButton(t("تسجيل أحدث نتائج بدون فحص جديد", "Record latest results without rescanning"));
        recordLatest.setOnClickListener(v -> {
            String name = location.getText().toString().trim();
            if (name.isEmpty()) name = t("موقع بدون اسم", "Unnamed location");
            recordSurvey(name);
            showTab(2);
        });
        record.addView(recordLatest);
        content.addView(record);

        List<SurveyStore.Sample> samples = SurveyStore.parse(prefs.getString("survey_samples", ""));
        LinearLayout stats = card();
        stats.addView(text(t("نتائج المواقع", "Location results") + " • " + samples.size()
                + " " + t("عينة", "samples"), 18, TEXT, true));
        if (samples.isEmpty()) {
            stats.addView(text(t("لا توجد عينات بعد.", "No samples yet."), 14, MUTED, false));
        } else {
            for (Map.Entry<String, int[]> e : SurveyStore.byLocation(samples).entrySet()) {
                int[] a = e.getValue();
                int avg = Math.round((float) a[1] / a[0]);
                int avgScore = Math.round((float) a[4] / a[0]);
                stats.addView(text(e.getKey() + " — " + SurveyStore.coverageLabel(avg, arabic), 16, TEXT, true));
                stats.addView(text(t("العينات", "Samples") + ": " + a[0]
                        + " • " + t("المتوسط", "Average") + ": " + avg + " dBm"
                        + " • " + t("الأضعف", "Weakest") + ": " + a[2]
                        + " • " + t("الأقوى", "Strongest") + ": " + a[3]
                        + " • " + t("متوسط الأمان", "Avg security") + ": " + avgScore + "/100", 13, MUTED, false));
                addSpace(stats, 8);
            }
            LinearLayout actions = new LinearLayout(this);
            actions.setOrientation(LinearLayout.HORIZONTAL);
            Button export = secondaryButton(t("تصدير CSV", "Export CSV"));
            export.setOnClickListener(v -> shareText(SurveyStore.csv(samples)));
            Button clear = secondaryButton(t("مسح المسح", "Clear survey"));
            clear.setOnClickListener(v -> new AlertDialog.Builder(this)
                    .setTitle(t("مسح المسح الموقعي؟", "Clear site survey?"))
                    .setMessage(t("سيتم حذف كل العينات من الجهاز.", "All samples will be deleted from this device."))
                    .setPositiveButton(t("مسح", "Clear"), (d, w) -> {
                        prefs.edit().remove("survey_samples").apply();
                        showTab(2);
                    })
                    .setNegativeButton(t("إلغاء", "Cancel"), null)
                    .show());
            actions.addView(export, new LinearLayout.LayoutParams(0, dp(46), 1));
            View gap = new View(this);
            actions.addView(gap, new LinearLayout.LayoutParams(dp(8), 1));
            actions.addView(clear, new LinearLayout.LayoutParams(0, dp(46), 1));
            stats.addView(actions);
        }
        content.addView(stats);
    }

    private void recordSurvey(String location) {
        if (results.isEmpty()) {
            Toast.makeText(this, t("لا توجد نتائج فحص بعد. اضغط فحص أولًا.",
                    "No scan results yet. Scan first."), Toast.LENGTH_LONG).show();
            return;
        }
        List<SurveyStore.Sample> samples = SurveyStore.parse(prefs.getString("survey_samples", ""));
        long now = System.currentTimeMillis();
        for (ScanResult r : results) {
            samples.add(new SurveyStore.Sample(now, location, ssid(r), r.BSSID, r.level,
                    r.frequency, AuditEngine.channelFromFrequency(r.frequency),
                    AuditEngine.analyze(r.capabilities).score));
        }
        prefs.edit().putString("survey_samples", SurveyStore.encodeAll(samples)).apply();
        Toast.makeText(this, t("تم تسجيل عينة الموقع.", "Location sample recorded."), Toast.LENGTH_SHORT).show();
    }

    private void showPasswordTab() {
        LinearLayout c = card();
        c.addView(text(t("فحص قوة كلمة مرور شبكتك", "Check your Wi-Fi passphrase strength"), 21, TEXT, true));
        addSpace(c, 6);
        c.addView(text(t("الفحص محلي بالكامل: لا تُحفظ كلمة المرور ولا تُرسل لأي مكان.",
                "The check is fully local: the passphrase is not stored or transmitted anywhere."), 14, MUTED, false));
        addSpace(c, 12);

        final EditText input = new EditText(this);
        input.setHint(t("كلمة مرور الواي فاي الخاصة بك", "Your own Wi-Fi passphrase"));
        input.setTextColor(TEXT);
        input.setHintTextColor(MUTED);
        input.setSingleLine(true);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        if (Build.VERSION.SDK_INT >= 26) {
            input.setAutofillHints(View.AUTOFILL_HINT_PASSWORD);
            input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        }
        input.setPadding(dp(14), dp(10), dp(14), dp(10));
        input.setBackground(rounded(PANEL_2, Color.rgb(45, 91, 122), 14));
        c.addView(input, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(54)));

        final CheckBox show = new CheckBox(this);
        show.setText(t("إظهار كلمة المرور", "Show passphrase"));
        show.setTextColor(MUTED);
        show.setOnCheckedChangeListener((button, checked) -> {
            int pos = input.getSelectionStart();
            input.setInputType(InputType.TYPE_CLASS_TEXT | (checked
                    ? InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    : InputType.TYPE_TEXT_VARIATION_PASSWORD));
            input.setSelection(Math.max(0, Math.min(pos, input.length())));
        });
        c.addView(show);

        final TextView result = text("", 17, TEXT, true);
        final ProgressBar bar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        bar.setMax(100);
        final LinearLayout adviceBox = new LinearLayout(this);
        adviceBox.setOrientation(LinearLayout.VERTICAL);
        c.addView(result);
        c.addView(bar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(16)));
        addSpace(c, 8);
        c.addView(adviceBox);

        Runnable evaluate = () -> {
            PasswordStrength.Result r = PasswordStrength.evaluate(input.getText().toString(), arabic);
            result.setText(PasswordStrength.label(r.score, arabic) + " • " + r.score + "/100"
                    + " • ~" + Math.round(r.entropyBits) + " bits");
            result.setTextColor(scoreColor(r.score));
            bar.setProgress(r.score);
            bar.setContentDescription(t("قوة كلمة المرور", "Passphrase strength") + ": " + r.score + "/100");
            adviceBox.removeAllViews();
            for (String advice : r.advice) {
                adviceBox.addView(text("• " + advice, 14, MUTED, false));
            }
        };
        input.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            public void onTextChanged(CharSequence s, int a, int b, int c) { evaluate.run(); }
            public void afterTextChanged(Editable s) {}
        });
        evaluate.run();
        content.addView(c);

        LinearLayout gen = card();
        gen.addView(text(t("مولّد عبارة مرور قوية", "Strong passphrase generator"), 18, TEXT, true));
        gen.addView(text(t("يولّد عبارة طويلة عشوائيًا على الجهاز. غيّرها في الراوتر فقط إذا كنت مالك الشبكة، واحفظها في مدير كلمات مرور.",
                "Generates a long random passphrase on-device. Change it on the router only if you own the network, and store it in a password manager."), 14, MUTED, false));
        addSpace(gen, 10);
        final TextView generated = text("", 17, ACCENT, true);
        generated.setTextIsSelectable(true);
        gen.addView(generated);
        addSpace(gen, 8);
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button make = primaryButton(t("توليد", "Generate"));
        make.setOnClickListener(v -> generated.setText(generatePassphrase()));
        Button copy = secondaryButton(t("نسخ", "Copy"));
        copy.setOnClickListener(v -> {
            if (generated.getText().length() == 0) generated.setText(generatePassphrase());
            copyText(generated.getText().toString(), t("تم نسخ عبارة المرور.", "Passphrase copied."), true);
        });
        actions.addView(make, new LinearLayout.LayoutParams(0, dp(50), 1));
        View gap = new View(this);
        actions.addView(gap, new LinearLayout.LayoutParams(dp(8), 1));
        actions.addView(copy, new LinearLayout.LayoutParams(0, dp(50), 1));
        gen.addView(actions);
        content.addView(gen);

        LinearLayout qr = card();
        qr.addView(text(t("مشاركة شبكتك برمز QR", "Share your network with a QR code"), 18, TEXT, true));
        qr.addView(text(t("يرسم رمز QR محليًا لشبكة تملكها. الرمز نفسه يحتوي كلمة المرور، فعامله كسر ولا تشاركه إلا مع من تثق بهم.",
                "Draws a QR code locally for a network you own. The code itself contains the passphrase, so treat it as a secret and share it only with people you trust."), 14, MUTED, false));
        addSpace(qr, 10);
        final EditText qrSsid = new EditText(this);
        qrSsid.setHint("SSID");
        qrSsid.setTextColor(TEXT);
        qrSsid.setHintTextColor(MUTED);
        qrSsid.setSingleLine(true);
        qrSsid.setPadding(dp(14), dp(10), dp(14), dp(10));
        qrSsid.setBackground(rounded(PANEL_2, Color.rgb(45, 91, 122), 14));
        qr.addView(qrSsid, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)));
        addSpace(qr, 8);
        final EditText qrPass = new EditText(this);
        qrPass.setHint(t("كلمة مرور شبكتك", "Your network passphrase"));
        qrPass.setTextColor(TEXT);
        qrPass.setHintTextColor(MUTED);
        qrPass.setSingleLine(true);
        qrPass.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        if (Build.VERSION.SDK_INT >= 26) {
            qrPass.setAutofillHints(View.AUTOFILL_HINT_PASSWORD);
            qrPass.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        }
        qrPass.setPadding(dp(14), dp(10), dp(14), dp(10));
        qrPass.setBackground(rounded(PANEL_2, Color.rgb(45, 91, 122), 14));
        qr.addView(qrPass, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(52)));
        addSpace(qr, 8);
        final String[] securityTypes = {"WPA", "WPA3", "WEP", "NOPASS"};
        final int[] securityIndex = {0};
        final Button securityButton = secondaryButton(t("الحماية: ", "Security: ") + securityTypes[0]);
        securityButton.setOnClickListener(v -> {
            securityIndex[0] = (securityIndex[0] + 1) % securityTypes.length;
            securityButton.setText(t("الحماية: ", "Security: ") + securityTypes[securityIndex[0]]);
        });
        qr.addView(securityButton);
        final CheckBox hidden = new CheckBox(this);
        hidden.setText(t("شبكة مخفية", "Hidden network"));
        hidden.setTextColor(MUTED);
        qr.addView(hidden);
        final TextView payload = text("", 14, ACCENT, false);
        payload.setTextIsSelectable(true);
        payload.setVisibility(View.GONE);
        qr.addView(payload);
        final CheckBox showPayload = new CheckBox(this);
        showPayload.setText(t("إظهار نص QR (يحتوي كلمة المرور)", "Show QR payload (contains passphrase)"));
        showPayload.setTextColor(MUTED);
        showPayload.setOnCheckedChangeListener((button, checked) ->
                payload.setVisibility(checked ? View.VISIBLE : View.GONE));
        qr.addView(showPayload);
        final ImageView qrImage = new ImageView(this);
        qrImage.setContentDescription(t("رمز QR لمشاركة شبكتك", "QR code for sharing your network"));
        qrImage.setBackgroundColor(Color.WHITE);
        qrImage.setPadding(dp(12), dp(12), dp(12), dp(12));
        qrImage.setVisibility(View.GONE);
        LinearLayout.LayoutParams qrLp = new LinearLayout.LayoutParams(dp(260), dp(260));
        qrLp.gravity = Gravity.CENTER_HORIZONTAL;
        qrLp.setMargins(0, dp(10), 0, dp(4));
        qr.addView(qrImage, qrLp);
        addSpace(qr, 8);
        LinearLayout qrActions = new LinearLayout(this);
        qrActions.setOrientation(LinearLayout.HORIZONTAL);
        Button makePayload = primaryButton(t("إنشاء النص", "Create payload"));
        makePayload.setOnClickListener(v -> {
            String value = AdvancedAudit.wifiQrPayload(
                    qrSsid.getText().toString(), qrPass.getText().toString(),
                    securityTypes[securityIndex[0]], hidden.isChecked());
            payload.setText(value);
            try {
                lastQrBitmap = createQrBitmap(value, 720);
                qrImage.setImageBitmap(lastQrBitmap);
                qrImage.setVisibility(View.VISIBLE);
            } catch (Exception e) {
                qrImage.setVisibility(View.GONE);
                Toast.makeText(this, t("تعذر رسم QR؛ النص جاهز للنسخ.", "Could not draw the QR code; the payload is ready to copy."), Toast.LENGTH_LONG).show();
            }
        });
        Button copyPayload = secondaryButton(t("نسخ", "Copy"));
        copyPayload.setOnClickListener(v -> {
            if (payload.getText().length() == 0) makePayload.performClick();
            copyText(payload.getText().toString(), t("تم نسخ نص QR.", "QR payload copied."), true);
        });
        qrActions.addView(makePayload, new LinearLayout.LayoutParams(0, dp(50), 1));
        View qrGap = new View(this);
        qrActions.addView(qrGap, new LinearLayout.LayoutParams(dp(8), 1));
        qrActions.addView(copyPayload, new LinearLayout.LayoutParams(0, dp(50), 1));
        qr.addView(qrActions);
        addSpace(qr, 8);
        Button shareQr = secondaryButton(t("مشاركة صورة QR", "Share QR image"));
        shareQr.setOnClickListener(v -> {
            if (lastQrBitmap == null) makePayload.performClick();
            if (lastQrBitmap != null) {
                new AlertDialog.Builder(this)
                        .setTitle(t("مشاركة QR", "Share QR"))
                        .setMessage(t("الصورة تحتوي كلمة مرور شبكتك. شاركها فقط مع أشخاص تثق بهم.",
                                "The image contains your network passphrase. Share it only with people you trust."))
                        .setPositiveButton(t("مشاركة", "Share"), (d, w) -> shareQrImage())
                        .setNegativeButton(t("إلغاء", "Cancel"), null)
                        .show();
            }
        });
        qr.addView(shareQr);
        content.addView(qr);
    }

    private Bitmap createQrBitmap(String value, int size) throws Exception {
        Map<EncodeHintType, Object> hints = new HashMap<>();
        hints.put(EncodeHintType.CHARACTER_SET, "UTF-8");
        hints.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.M);
        hints.put(EncodeHintType.MARGIN, 1);
        BitMatrix matrix = new QRCodeWriter().encode(value, BarcodeFormat.QR_CODE, size, size, hints);
        Bitmap bitmap = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
        for (int y = 0; y < size; y++) {
            for (int x = 0; x < size; x++) {
                bitmap.setPixel(x, y, matrix.get(x, y) ? Color.BLACK : Color.WHITE);
            }
        }
        return bitmap;
    }

    private String generatePassphrase() {
        String[] words = {"amber", "harbor", "cedar", "orbit", "velvet", "falcon", "meadow", "quartz", "river", "solar", "willow", "zephyr", "cobalt", "garden", "lunar", "marble", "nectar", "ocean", "pepper", "rocket", "saffron", "timber", "urban", "violet", "walnut", "yellow", "zenith", "anchor", "breeze", "canyon", "delta", "ember", "atlas", "beacon", "birch", "comet", "copper", "coral", "crane", "crystal", "desert", "dolphin", "eagle", "fern", "flint", "forest", "glacier", "granite", "hazel", "island", "ivory", "jasmine", "juniper", "kettle", "lagoon", "lantern", "laurel", "lemon", "lilac", "magnet", "mango", "maple", "meteor", "mint", "misty", "mountain", "nebula", "nutmeg", "oasis", "olive", "onyx", "opal", "orchard", "otter", "panda", "pearl", "pebble", "pine", "pioneer", "planet", "plaza", "plum", "polar", "prairie", "prism", "puddle", "pumice", "quiver", "radar", "rain", "raven", "reef", "ribbon", "ridge", "robin", "saddle", "sage", "sand", "sapphire", "scarlet", "sequoia", "shadow", "shell", "silver", "sky", "slate", "snow", "sparrow", "spring", "stone", "storm", "stream", "summit", "sunset", "surf", "swan", "talon", "temple", "terra", "thistle", "tide", "tiger", "topaz", "trail", "tulip", "tundra", "turtle", "twilight"};
        SecureRandom random = new SecureRandom();
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < 7; i++) {
            if (i > 0) b.append('-');
            String w = words[random.nextInt(words.length)];
            b.append(Character.toUpperCase(w.charAt(0))).append(w.substring(1));
        }
        b.append('-').append(10 + random.nextInt(90)).append("!#$%*".charAt(random.nextInt(5)));
        return b.toString();
    }

    private String[][] checklistItems() {
        return new String[][]{
                {"فعّلت WPA3، أو WPA2-AES على الأقل، وعطّلت WEP/TKIP", "Enabled WPA3, or at least WPA2-AES, and disabled WEP/TKIP"},
                {"عطّلت WPS خصوصًا وضع PIN", "Disabled WPS, especially PIN mode"},
                {"غيّرت كلمة مرور إدارة الراوتر عن الافتراضية", "Changed the router admin password from its default"},
                {"كلمة مرور الواي فاي 16 حرفًا أو أكثر وغير مستخدمة في مكان آخر", "Wi-Fi passphrase is 16+ characters and not reused elsewhere"},
                {"حدّثت البرنامج الثابت للراوتر من الشركة المصنعة", "Updated router firmware from the manufacturer"},
                {"عطّلت الإدارة عن بُعد من الإنترنت", "Disabled remote administration from the Internet"},
                {"عطّلت UPnP أو قيّدته إن لم أكن أحتاجه", "Disabled or restricted UPnP if not needed"},
                {"أنشأت شبكة ضيوف منفصلة للزوار والأجهزة الذكية", "Created a separate guest network for visitors and smart devices"},
                {"اخترت قناة قليلة الازدحام واختبرت السرعة", "Selected a low-congestion channel and tested speed"},
                {"احتفظت بنسخة آمنة من إعدادات الراوتر وكلمات المرور", "Stored router settings and passwords securely"}
        };
    }

    private void showHardenTab() {
        LinearLayout intro = card();
        intro.addView(text(t("قائمة تحصين الراوتر", "Router hardening checklist"), 21, TEXT, true));
        intro.addView(text(t("طبّقها على شبكة تملكها أو لديك إذن صريح بإدارتها. تُحفظ علامات الإنجاز على الجهاز فقط.",
                "Apply this to a network you own or are explicitly authorized to administer. Checkmarks are stored only on this device."), 14, MUTED, false));
        content.addView(tagged(intro, "reports"));

        LinearLayout c = card();
        final TextView progress = text("", 16, ACCENT, true);
        c.addView(progress);
        addSpace(c, 8);
        String[][] items = checklistItems();
        final List<CheckBox> boxes = new ArrayList<>();
        Runnable updateProgress = () -> {
            int done = 0;
            for (CheckBox box : boxes) if (box.isChecked()) done++;
            progress.setText(t("الإنجاز", "Progress") + ": " + done + "/" + items.length
                    + " (" + Math.round(done * 100f / items.length) + "%)");
        };
        for (int i = 0; i < items.length; i++) {
            final int index = i;
            CheckBox box = new CheckBox(this);
            box.setText(arabic ? items[i][0] : items[i][1]);
            box.setTextColor(TEXT);
            box.setTextSize(15);
            box.setPadding(dp(4), dp(8), dp(4), dp(8));
            box.setChecked(prefs.getBoolean("check_" + i, false));
            box.setOnCheckedChangeListener((button, checked) -> {
                prefs.edit().putBoolean("check_" + index, checked).apply();
                updateProgress.run();
            });
            boxes.add(box);
            c.addView(box);
        }
        updateProgress.run();
        addSpace(c, 10);
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        Button share = secondaryButton(t("مشاركة التقرير", "Share report"));
        share.setOnClickListener(v -> showReportShareOptions());
        Button reset = secondaryButton(t("تصفير القائمة", "Reset checklist"));
        reset.setOnClickListener(v -> {
            SharedPreferences.Editor e = prefs.edit();
            for (int i = 0; i < items.length; i++) e.remove("check_" + i);
            e.apply();
            showTab(4);
        });
        actions.addView(share, new LinearLayout.LayoutParams(0, dp(46), 1));
        View gap = new View(this);
        actions.addView(gap, new LinearLayout.LayoutParams(dp(8), 1));
        actions.addView(reset, new LinearLayout.LayoutParams(0, dp(46), 1));
        c.addView(actions);
        addSpace(c, 8);
        Button html = secondaryButton(t("مشاركة تقرير HTML مخفي", "Share redacted HTML report"));
        html.setOnClickListener(v -> shareHtmlReport(true));
        c.addView(html);
        addSpace(c, 8);
        LinearLayout backupActions = new LinearLayout(this);
        backupActions.setOrientation(LinearLayout.HORIZONTAL);
        Button backup = secondaryButton(t("نسخة احتياطية JSON", "JSON backup"));
        backup.setOnClickListener(v -> shareBackup());
        Button restore = secondaryButton(t("استعادة نسخة", "Restore backup"));
        restore.setOnClickListener(v -> {
            Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
            intent.setType("application/json");
            intent.addCategory(Intent.CATEGORY_OPENABLE);
            try { startActivityForResult(intent, 7001); }
            catch (Exception ignored) {}
        });
        backupActions.addView(backup, new LinearLayout.LayoutParams(0, dp(46), 1));
        View backupGap = new View(this);
        backupActions.addView(backupGap, new LinearLayout.LayoutParams(dp(8), 1));
        backupActions.addView(restore, new LinearLayout.LayoutParams(0, dp(46), 1));
        c.addView(backupActions);
        content.addView(c);

        LinearLayout about = card();
        about.addView(text(t("الخصوصية والاستخدام المسؤول", "Privacy and responsible use"), 18, TEXT, true));
        about.addView(text(t("WiFi Auditor Pro 4.7.0 بلا خادم وبلا إرسال تلقائي، ولا ينضم للشبكات، ولا يخمّن كلمات المرور. إذن INTERNET موجود فقط حتى يستطيع الاستطلاع المصرح به فتح فحوص اتصال بأجهزة شبكتك المحلية عندما تبدأه وتؤكد التصريح؛ التطبيق لا يرسل شيئًا إلى الإنترنت. لا تغادر بيانات الفحص الجهاز إلا إذا نسختها أو شاركتها بنفسك. قاعدة الشركات المحلية تضم "
                        + VendorDb.recordCount() + " سجل OUI. توليد QR يستخدم ZXing Core 3.5.3 بترخيص Apache 2.0. استخدمه لفحص شبكتك أو شبكة لديك إذن صريح بفحصها.",
                "WiFi Auditor Pro 4.7.0 has no server and no automatic transmission, never joins networks, and never guesses passwords. Its INTERNET permission exists only so the authorized-reconnaissance feature can open connect-only checks to devices on your own local network when you start it and confirm authorization; nothing is sent to the Internet by the app. Local scan data leaves the device only if you copy or share it. Its local vendor database contains "
                        + VendorDb.recordCount() + " OUI records. QR generation uses ZXing Core 3.5.3 under Apache License 2.0. Use it on your own network or one you are explicitly authorized to audit."), 14, MUTED, false));
        content.addView(tagged(about, "settings"));
    }

    private ScanResult connectedResult() {
        try {
            if (wifiManager == null || wifiManager.getConnectionInfo() == null) return null;
            String bssid = wifiManager.getConnectionInfo().getBSSID();
            if (bssid == null) return null;
            for (ScanResult r : results) {
                if (bssid.equalsIgnoreCase(r.BSSID)) return r;
            }
        } catch (Exception ignored) {}
        return null;
    }

    private void showReportShareOptions() {
        new AlertDialog.Builder(this)
                .setTitle(t("مشاركة التقرير", "Share report"))
                .setMessage(t("التقرير الكامل يحتوي أسماء الشبكات وBSSID. النسخة المخفية تستبدلها بعلامات، وهي الأنسب للمشاركة العامة.",
                        "The full report contains SSIDs and BSSIDs. The redacted version replaces them and is safer for public sharing."))
                .setPositiveButton(t("مخفي (موصى به)", "Redacted (recommended)"),
                        (d, w) -> shareText(buildReport(true)))
                .setNeutralButton(t("كامل", "Full"), (d, w) -> shareText(buildReport(false)))
                .setNegativeButton(t("إلغاء", "Cancel"), null)
                .show();
    }

    private String buildReport() { return buildReport(false); }

    private String buildReport(boolean redact) {
        StringBuilder b = new StringBuilder();
        b.append("WiFi Auditor Pro — ").append(t("تقرير فحص دفاعي", "Defensive audit report")).append("\n");
        b.append(new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US).format(new Date())).append("\n\n");
        if (results.isEmpty()) {
            b.append(t("لا توجد نتائج فحص في هذه الجلسة.", "No scan results in this session.")).append("\n");
        } else {
            int risky = 0;
            for (ScanResult r : results) if (AuditEngine.analyze(r.capabilities).risky()) risky++;
            b.append(t("الشبكات", "Networks")).append(": ").append(results.size())
                    .append(" • ").append(t("تحتاج انتباهًا", "Need attention")).append(": ").append(risky)
                    .append(" • ").append(t("أفضل قناة 2.4 GHz", "Best 2.4 GHz channel"))
                    .append(": ").append(best24Channel()).append("\n\n");
            for (ScanResult r : results) {
                AuditEngine.Result a = AuditEngine.analyze(r.capabilities);
                int channel = AuditEngine.channelFromFrequency(r.frequency);
                b.append("• ").append(redact ? "[SSID hidden]" : ssid(r)).append(" — ").append(a.security)
                        .append(" ").append(a.score).append("/100")
                        .append(" — ").append(AuditEngine.band(r.frequency))
                        .append(" ch ").append(channel < 0 ? "—" : channel)
                        .append(" — ").append(r.level).append(" dBm")
                        .append(" — ").append(VendorDb.lookup(r.BSSID))
                        .append(" — ").append(redact ? "[BSSID hidden]" : r.BSSID).append("\n");
                for (String rec : AuditEngine.recommendations(a, arabic)) {
                    b.append("  - ").append(rec).append("\n");
                }
            }
        }
        String[][] items = checklistItems();
        int done = 0;
        for (int i = 0; i < items.length; i++) if (prefs.getBoolean("check_" + i, false)) done++;
        b.append("\n").append(t("تحصين الراوتر", "Router hardening")).append(": ")
                .append(done).append("/").append(items.length).append("\n");
        if (!results.isEmpty()) {
            String testLog = prefs.getString("scan_history", "");
            int surveySamples = SurveyStore.parse(prefs.getString("survey_samples", "")).size();
            testLog = (testLog == null ? "" : testLog)
                    + (surveySamples > 0 ? "\nSite survey samples: " + surveySamples : "");
            String baseline = prefs.getString("baseline_counts", "");
            int[] baselineCounts = baseline == null || baseline.isEmpty()
                    ? null : FindingEngine.decodeCounts(baseline);
            java.util.List<FindingEngine.Finding> reportFindings = currentFindings(redact);
            b.append(FindingEngine.reportSection(reportFindings, arabic, testLog, baselineCounts));
            b.append(PentestWorkflow.reportSection(
                    PentestWorkflow.Engagement.decode(prefs.getString("pentest_engagement", "")),
                    PentestWorkflow.rankAttackSurface(reportFindings), arabic));
            b.append(WirelessIntel.reportSection(wirelessBssList(),
                    WirelessIntel.configChanges(prefs.getString("wireless_baseline", ""),
                            wirelessBssList()), arabic));
        }
        if (reconResult != null) {
            b.append(NetworkRecon.reportSection(reconResult, arabic, redact));
            b.append(AuditChecks.reportSection(dnsResult, httpResult, tlsResult, arabic, redact));
            b.append(ActiveTestingIntel.reportSection(activeHostExposures(),
                    dnsObservations(), arabic));
            b.append(DeviceFingerprint.reportSection(fingerprintEvidence(), arabic));
            b.append(ChannelVisuals.reportSection(channelSpans(),
                    SurveyStore.parse(prefs.getString("survey_samples", "")), arabic));
            b.append(arabic
                    ? "\nحدود: تعريف الخدمة بالمنفذ تخمين ما لم يؤكده بانر؛ مراجع CVE لفئات معروفة ولا تؤكد قابلية جهاز للاستغلال؛ غياب الرد لا يثبت غياب الجهاز.\n"
                    : "\nLimitations: port-based service labels are guesses unless a banner confirms them; CVE references are vulnerability classes and do not confirm a device is exploitable; no answer does not prove a device is absent.\n");
        }
        b.append("\n").append(t("ملحوظة: تحليل سلبي للشبكات الظاهرة، واستطلاع اتصال فقط للشبكة المتصل بها عند تأكيد التصريح؛ لا انضمام لشبكات ولا تخمين كلمات مرور ولا استغلال.",
                "Note: passive analysis of advertised networks, plus connect-only reconnaissance of the connected network after authorization confirmation; no joining networks, password guessing, or exploitation."));
        return b.toString();
    }

    private Uri cacheUri(File file) {
        return Uri.parse("content://com.dreamscape.wifiauditor.files/" + file.getName());
    }

    private void shareQrImage() {
        try {
            File dir = new File(getCacheDir(), "qr");
            if (!dir.exists()) dir.mkdirs();
            File file = new File(dir, "wifi-qr.png");
            FileOutputStream out = new FileOutputStream(file);
            lastQrBitmap.compress(Bitmap.CompressFormat.PNG, 100, out);
            out.close();
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("image/png");
            intent.putExtra(Intent.EXTRA_STREAM, cacheUri(file));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, t("مشاركة صورة QR", "Share QR image")));
        } catch (Exception e) {
            Toast.makeText(this, t("تعذرت مشاركة صورة QR.", "Could not share the QR image."), Toast.LENGTH_LONG).show();
        }
    }

    private void sharePdfReport(boolean redact) {
        try {
            File dir = new File(getCacheDir(), "reports");
            if (!dir.exists()) dir.mkdirs();
            File file = new File(dir, "wifi-audit-report.pdf");
            PdfDocument doc = new PdfDocument();
            Paint titlePaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            titlePaint.setColor(Color.rgb(7, 17, 28));
            titlePaint.setTextSize(20);
            titlePaint.setTypeface(Typeface.DEFAULT_BOLD);
            Paint bodyPaint = new Paint(Paint.ANTI_ALIAS_FLAG);
            bodyPaint.setColor(Color.rgb(30, 45, 60));
            bodyPaint.setTextSize(11);
            String[] lines = buildReport(redact).split("\n");
            int pageNumber = 1;
            int index = 0;
            while (index < lines.length || pageNumber == 1) {
                PdfDocument.PageInfo info = new PdfDocument.PageInfo.Builder(595, 842, pageNumber).create();
                PdfDocument.Page page = doc.startPage(info);
                Canvas canvas = page.getCanvas();
                canvas.drawColor(Color.WHITE);
                float y = 48;
                if (pageNumber == 1) {
                    canvas.drawText("WiFi Auditor Pro", 40, y, titlePaint);
                    y += 30;
                }
                while (index < lines.length && y < 800) {
                    String line = lines[index++];
                    if (line.length() > 105) line = line.substring(0, 105);
                    canvas.drawText(line, 40, y, bodyPaint);
                    y += 16;
                }
                canvas.drawText(String.valueOf(pageNumber), 285, 820, bodyPaint);
                doc.finishPage(page);
                pageNumber++;
                if (index >= lines.length) break;
            }
            FileOutputStream out = new FileOutputStream(file);
            doc.writeTo(out);
            out.close();
            doc.close();
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("application/pdf");
            intent.putExtra(Intent.EXTRA_STREAM, cacheUri(file));
            intent.putExtra(Intent.EXTRA_SUBJECT, "WiFi Auditor Pro report");
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, t("مشاركة تقرير PDF", "Share PDF report")));
        } catch (Exception e) {
            Toast.makeText(this, t("تعذر إنشاء تقرير PDF.", "Could not create the PDF report."), Toast.LENGTH_LONG).show();
        }
    }


    private String escapeHtml(String value) {
        return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;");
    }

    private void shareHtmlReport(boolean redact) {
        try {
            File dir = new File(getCacheDir(), "reports");
            if (!dir.exists()) dir.mkdirs();
            File file = new File(dir, "wifi-audit-report.html");
            String html = "<!doctype html><html lang=\"" + (arabic ? "ar" : "en")
                    + "\" dir=\"" + (arabic ? "rtl" : "ltr") + "\"><head><meta charset=\"utf-8\">"
                    + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                    + "<title>WiFi Auditor Pro</title><style>body{font-family:system-ui,sans-serif;"
                    + "background:#07111c;color:#f0f8ff;margin:0;padding:24px}main{max-width:900px;margin:auto}"
                    + "pre{white-space:pre-wrap;background:#0d1e2e;border:1px solid #1f435e;border-radius:16px;"
                    + "padding:20px;line-height:1.55}h1{color:#00e5be}</style></head><body><main>"
                    + "<h1>WiFi Auditor Pro</h1><pre>" + escapeHtml(buildReport(redact))
                    + "</pre></main></body></html>";
            FileOutputStream out = new FileOutputStream(file);
            out.write(html.getBytes("UTF-8"));
            out.close();
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("text/html");
            intent.putExtra(Intent.EXTRA_STREAM, cacheUri(file));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, t("مشاركة تقرير HTML", "Share HTML report")));
        } catch (Exception e) {
            Toast.makeText(this, t("تعذر إنشاء تقرير HTML.", "Could not create the HTML report."), Toast.LENGTH_LONG).show();
        }
    }

    private void shareBackup() {
        try {
            JSONObject root = new JSONObject();
            root.put("format", "wifi-auditor-pro-backup");
            root.put("version", 3);
            JSONObject data = new JSONObject();
            for (Map.Entry<String, ?> e : prefs.getAll().entrySet()) {
                Object value = e.getValue();
                if (value instanceof String || value instanceof Boolean
                        || value instanceof Integer || value instanceof Long || value instanceof Float) {
                    data.put(e.getKey(), value);
                }
            }
            root.put("data", data);
            File dir = new File(getCacheDir(), "reports");
            if (!dir.exists()) dir.mkdirs();
            File file = new File(dir, "wifi-auditor-backup.json");
            FileOutputStream out = new FileOutputStream(file);
            out.write(root.toString(2).getBytes("UTF-8"));
            out.close();
            Intent intent = new Intent(Intent.ACTION_SEND);
            intent.setType("application/json");
            intent.putExtra(Intent.EXTRA_STREAM, cacheUri(file));
            intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            startActivity(Intent.createChooser(intent, t("مشاركة النسخة الاحتياطية", "Share backup")));
        } catch (Exception e) {
            Toast.makeText(this, t("تعذر إنشاء النسخة الاحتياطية.", "Could not create the backup."), Toast.LENGTH_LONG).show();
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != 7001 || resultCode != RESULT_OK || data == null || data.getData() == null) return;
        try {
            InputStream in = getContentResolver().openInputStream(data.getData());
            BufferedReader reader = new BufferedReader(new InputStreamReader(in, "UTF-8"));
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = reader.readLine()) != null) {
                sb.append(line).append('\n');
                if (sb.length() > 2_000_000) throw new IllegalArgumentException("Backup too large");
            }
            reader.close();
            JSONObject root = new JSONObject(sb.toString());
            if (!"wifi-auditor-pro-backup".equals(root.optString("format"))) {
                throw new IllegalArgumentException("Invalid backup");
            }
            JSONObject values = root.getJSONObject("data");
            SharedPreferences.Editor editor = prefs.edit();
            java.util.Iterator<String> keys = values.keys();
            while (keys.hasNext()) {
                String key = keys.next();
                Object value = values.get(key);
                if (value instanceof String) editor.putString(key, (String) value);
                else if (value instanceof Boolean) editor.putBoolean(key, (Boolean) value);
                else if (value instanceof Integer) editor.putInt(key, (Integer) value);
                else if (value instanceof Long) editor.putLong(key, (Long) value);
                else if (value instanceof Double) editor.putFloat(key, ((Double) value).floatValue());
            }
            editor.apply();
            arabic = prefs.getBoolean("arabic", arabic);
            lightTheme = prefs.getBoolean("light_theme", lightTheme);
            sortMode = prefs.getInt("sort_mode", sortMode);
            applyPalette();
            buildShell();
            Toast.makeText(this, t("تمت استعادة النسخة الاحتياطية.", "Backup restored."), Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, t("ملف النسخة الاحتياطية غير صالح.", "Invalid backup file."), Toast.LENGTH_LONG).show();
        }
    }

    private void copyText(String value, String toast) { copyText(value, toast, false); }

    private void copyText(final String value, String toast, boolean sensitive) {
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm != null) {
            ClipData clip = ClipData.newPlainText("WiFi Auditor Pro", value);
            if (sensitive && Build.VERSION.SDK_INT >= 33) {
                android.os.PersistableBundle extras = new android.os.PersistableBundle();
                extras.putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true);
                clip.getDescription().setExtras(extras);
            }
            cm.setPrimaryClip(clip);
            if (sensitive) {
                handler.postDelayed(() -> {
                    try {
                        ClipboardManager current = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                        if (current != null && current.hasPrimaryClip()
                                && current.getPrimaryClip().getItemCount() > 0
                                && value.equals(String.valueOf(current.getPrimaryClip().getItemAt(0).getText()))) {
                            current.setPrimaryClip(ClipData.newPlainText("", ""));
                        }
                    } catch (Exception ignored) {}
                }, 60000);
            }
        }
        Toast.makeText(this, toast, Toast.LENGTH_SHORT).show();
    }

    private void shareText(String value) {
        Intent intent = new Intent(Intent.ACTION_SEND);
        intent.setType("text/plain");
        intent.putExtra(Intent.EXTRA_SUBJECT, "WiFi Auditor Pro report");
        intent.putExtra(Intent.EXTRA_TEXT, value);
        startActivity(Intent.createChooser(intent, t("مشاركة التقرير", "Share report")));
    }
}
