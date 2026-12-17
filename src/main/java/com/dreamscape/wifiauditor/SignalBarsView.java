package com.dreamscape.wifiauditor;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.view.View;

/** Five-bar Wi-Fi signal indicator. */
public class SignalBarsView extends View {
    private final int level;
    private final int color;
    private final int inactiveColor;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

    public SignalBarsView(Context context, int level, int color, int inactiveColor,
                          String description) {
        super(context);
        this.level = level;
        this.color = color;
        this.inactiveColor = inactiveColor;
        setContentDescription(description);
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        float density = getResources().getDisplayMetrics().density;
        setMeasuredDimension((int) (42 * density), (int) (30 * density));
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float density = getResources().getDisplayMetrics().density;
        int active = level >= -50 ? 5 : level >= -60 ? 4 : level >= -67 ? 3
                : level >= -75 ? 2 : level >= -85 ? 1 : 0;
        float barWidth = 6 * density;
        float gap = 3 * density;
        for (int i = 0; i < 5; i++) {
            float height = (7 + i * 5) * density;
            float left = i * (barWidth + gap);
            paint.setColor(i < active ? color : inactiveColor);
            canvas.drawRoundRect(left, getHeight() - height, left + barWidth,
                    getHeight(), 2 * density, 2 * density, paint);
        }
    }
}
