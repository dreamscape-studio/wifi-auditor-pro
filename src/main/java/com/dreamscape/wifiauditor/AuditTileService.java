package com.dreamscape.wifiauditor;

import android.content.Intent;
import android.os.Build;
import android.service.quicksettings.TileService;

public class AuditTileService extends TileService {
    @Override public void onClick() {
        super.onClick();
        Intent intent = new Intent(this, MainActivity.class);
        intent.putExtra("open_tab", 0);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        if (Build.VERSION.SDK_INT >= 34) {
            android.app.PendingIntent pending = android.app.PendingIntent.getActivity(
                    this, 1, intent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT
                            | android.app.PendingIntent.FLAG_IMMUTABLE);
            startActivityAndCollapse(pending);
        } else {
            startActivityAndCollapse(intent);
        }
    }
}
