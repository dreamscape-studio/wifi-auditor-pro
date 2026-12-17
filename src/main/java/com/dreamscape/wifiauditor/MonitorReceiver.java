package com.dreamscape.wifiauditor;

import android.app.AlarmManager;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.os.SystemClock;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Background monitoring check (v4.9.0). Runs only when the user enabled
 * monitoring in More > Monitoring & alerts. Uses an inexact repeating
 * alarm (no exact-alarm permission, battery friendly).
 *
 * Honest Android limits: background Wi-Fi scans are throttled by the OS,
 * so a check reads the most recent scan results Android holds and asks
 * for a fresh scan best-effort. Device discovery is never run silently
 * in the background; new-device alerts come from the user's own
 * authorized discovery in the app. Nothing leaves the device.
 */
public final class MonitorReceiver extends BroadcastReceiver {
    static final String CHANNEL_ID = "wifi_monitoring";
    private static final int NOTIFICATION_ID = 4901;
    private static final long COOLDOWN_MS = 12L * 60L * 60L * 1000L;

    @Override
    public void onReceive(Context context, Intent intent) {
        SharedPreferences prefs = context.getSharedPreferences(
                "wifi_auditor_pro", Context.MODE_PRIVATE);
        if (!prefs.getBoolean("monitor_enabled", false)) return;
        runCheck(context, prefs);
    }

    /** Schedule (or reschedule) the inexact repeating check. */
    public static void schedule(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(
                "wifi_auditor_pro", Context.MODE_PRIVATE);
        int interval = Monitoring.normalizeInterval(
                prefs.getInt("monitor_interval_min", 60));
        AlarmManager alarms = (AlarmManager)
                context.getSystemService(Context.ALARM_SERVICE);
        if (alarms == null) return;
        alarms.setInexactRepeating(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + interval * 60_000L,
                interval * 60_000L, pendingIntent(context));
        prefs.edit().putLong("monitor_next_ms",
                Monitoring.nextRunMs(System.currentTimeMillis(), interval))
                .apply();
    }

    public static void cancel(Context context) {
        AlarmManager alarms = (AlarmManager)
                context.getSystemService(Context.ALARM_SERVICE);
        if (alarms != null) alarms.cancel(pendingIntent(context));
    }

    private static PendingIntent pendingIntent(Context context) {
        Intent intent = new Intent(context, MonitorReceiver.class);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 23) flags |= PendingIntent.FLAG_IMMUTABLE;
        return PendingIntent.getBroadcast(context, 4901, intent, flags);
    }

    /** One check; also callable from the UI "Check now" button. */
    public static List<Monitoring.Alert> runCheck(Context context,
                                                  SharedPreferences prefs) {
        List<WirelessIntel.Bss> bss = readScanResults(context);
        int score = connectedScore(context, bss);
        int previous = prefs.getInt("monitor_last_score", -1);
        Set<String> knownSsids = new HashSet<>();
        String storedSsids = prefs.getString("monitor_known_ssids", "");
        if (storedSsids != null && !storedSsids.isEmpty()) {
            for (String ssid : storedSsids.split("\n")) {
                if (!ssid.isEmpty()) knownSsids.add(ssid);
            }
        }
        List<Monitoring.Alert> alerts = Monitoring.evaluate(
                new HashSet<String>(), new HashSet<String>(),
                prefs.getString("wireless_baseline", ""), knownSsids,
                bss, previous, score);
        long now = System.currentTimeMillis();
        Map<String, String> cooldown = parseCooldown(
                prefs.getString("monitor_cooldown", ""));
        List<Monitoring.Alert> fresh = Monitoring.applyCooldown(
                alerts, cooldown, now, COOLDOWN_MS);
        String history = prefs.getString("monitor_history", "");
        for (Monitoring.Alert alert : fresh) {
            history = Monitoring.appendHistory(history, now, alert,
                    Monitoring.HISTORY_CAP);
            cooldown.put(alert.key,
                    Monitoring.cooldownRecord(now, alert.severity));
        }
        SharedPreferences.Editor edit = prefs.edit()
                .putString("monitor_history", history)
                .putString("monitor_cooldown", encodeCooldown(cooldown))
                .putString("monitor_last_check",
                        new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
                                .format(new Date(now)));
        if (score >= 0) edit.putInt("monitor_last_score", score);
        edit.apply();
        if (!fresh.isEmpty()) {
            int hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY);
            boolean quiet = Monitoring.inQuietHours(hour,
                    prefs.getInt("monitor_quiet_start", 23),
                    prefs.getInt("monitor_quiet_end", 7));
            if (!quiet) notifyUser(context, prefs, fresh);
        }
        return fresh;
    }

    private static List<WirelessIntel.Bss> readScanResults(Context context) {
        List<WirelessIntel.Bss> out = new ArrayList<>();
        try {
            WifiManager wifi = (WifiManager) context.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wifi == null) return out;
            try { wifi.startScan(); } catch (SecurityException ignored) {
                // Best effort only; cached results below are still read.
            }
            List<ScanResult> results = wifi.getScanResults();
            if (results == null) return out;
            for (ScanResult r : results) {
                int width = r.channelWidth == ScanResult.CHANNEL_WIDTH_40MHZ ? 40
                        : r.channelWidth == ScanResult.CHANNEL_WIDTH_80MHZ ? 80
                        : (r.channelWidth == ScanResult.CHANNEL_WIDTH_160MHZ
                           || r.channelWidth
                              == ScanResult.CHANNEL_WIDTH_80MHZ_PLUS_MHZ) ? 160
                        : 20;
                out.add(new WirelessIntel.Bss(r.SSID, r.BSSID, r.capabilities,
                        r.frequency, r.level, width));
            }
        } catch (SecurityException e) {
            // Location permission not granted: no scan data, no alerts.
            return out;
        }
        return out;
    }

    private static int connectedScore(Context context,
                                      List<WirelessIntel.Bss> bss) {
        try {
            WifiManager wifi = (WifiManager) context.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wifi == null) return -1;
            WifiInfo info = wifi.getConnectionInfo();
            if (info == null || info.getBSSID() == null) return -1;
            for (WirelessIntel.Bss b : bss) {
                if (info.getBSSID().equalsIgnoreCase(b.bssid)) {
                    return b.audit().score;
                }
            }
        } catch (SecurityException e) {
            return -1;
        }
        return -1;
    }

    private static void notifyUser(Context context, SharedPreferences prefs,
                                   List<Monitoring.Alert> alerts) {
        if (Build.VERSION.SDK_INT >= 33
                && context.checkSelfPermission(
                        "android.permission.POST_NOTIFICATIONS")
                        != PackageManager.PERMISSION_GRANTED) {
            return; // Alerts remain in history; user can grant in settings.
        }
        NotificationManager manager = (NotificationManager)
                context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (manager == null) return;
        boolean arabic = prefs.getBoolean("arabic", true);
        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID,
                    arabic ? "تنبيهات مراقبة الواي فاي" : "Wi-Fi monitoring alerts",
                    NotificationManager.IMPORTANCE_DEFAULT);
            manager.createNotificationChannel(channel);
        }
        Intent open = new Intent(context, MainActivity.class);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 23) flags |= PendingIntent.FLAG_IMMUTABLE;
        PendingIntent content = PendingIntent.getActivity(
                context, 4902, open, flags);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(context, CHANNEL_ID)
                : new Notification.Builder(context);
        builder.setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle(arabic
                        ? "WiFi Auditor Pro — تنبيه مراقبة"
                        : "WiFi Auditor Pro — monitoring alert")
                .setContentText(Monitoring.title(alerts.get(0).type, arabic))
                .setStyle(new Notification.BigTextStyle().bigText(
                        Monitoring.summaryText(alerts, arabic)))
                .setContentIntent(content)
                .setAutoCancel(true);
        manager.notify(NOTIFICATION_ID, builder.build());
    }

    static Map<String, String> parseCooldown(String encoded) {
        Map<String, String> out = new HashMap<>();
        if (encoded == null || encoded.isEmpty()) return out;
        for (String line : encoded.split("\n")) {
            int eq = line.lastIndexOf('=');
            if (eq > 0) out.put(line.substring(0, eq), line.substring(eq + 1));
        }
        return out;
    }

    static String encodeCooldown(Map<String, String> cooldown) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : cooldown.entrySet()) {
            if (sb.length() > 0) sb.append('\n');
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return sb.toString();
    }
}
