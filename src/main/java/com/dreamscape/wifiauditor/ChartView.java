package com.dreamscape.wifiauditor;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.View;

import java.util.List;

/** Lightweight accessible bar/sparkline chart with no external dependency. */
public class ChartView extends View {
    public static class Bar {
        public final String label;
        public final float value;
        public final int color;
        public Bar(String label, float value, int color) {
            this.label = label; this.value = value; this.color = color;
        }
    }

    private final List<Bar> bars;
    private final List<Float> points;
    private final int textColor;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

    public ChartView(Context context, List<Bar> bars, int textColor, String description) {
        super(context);
        this.bars = bars;
        this.points = null;
        this.textColor = textColor;
        setContentDescription(description);
    }

    public ChartView(Context context, List<Float> points, int color, int textColor, String description) {
        super(context);
        this.bars = null;
        this.points = points;
        this.textColor = textColor;
        paint.setColor(color);
        setContentDescription(description);
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        int width = MeasureSpec.getSize(widthSpec);
        setMeasuredDimension(width, (int) (180 * getResources().getDisplayMetrics().density));
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float density = getResources().getDisplayMetrics().density;
        float w = getWidth(), h = getHeight();
        if (bars != null && !bars.isEmpty()) {
            float max = 1f;
            for (Bar b : bars) max = Math.max(max, b.value);
            float slot = w / bars.size();
            float barWidth = Math.min(54 * density, slot * 0.62f);
            paint.setTextAlign(Paint.Align.CENTER);
            paint.setTextSize(12 * density);
            for (int i = 0; i < bars.size(); i++) {
                Bar b = bars.get(i);
                float cx = slot * i + slot / 2f;
                float barH = (h - 58 * density) * (b.value / max);
                paint.setColor(b.color);
                canvas.drawRoundRect(cx - barWidth / 2, h - 38 * density - barH,
                        cx + barWidth / 2, h - 38 * density, 8 * density, 8 * density, paint);
                paint.setColor(textColor);
                canvas.drawText(String.valueOf(Math.round(b.value)), cx,
                        h - 46 * density - barH, paint);
                String label = b.label.length() > 9 ? b.label.substring(0, 9) : b.label;
                canvas.drawText(label, cx, h - 14 * density, paint);
            }
            return;
        }
        if (points != null && points.size() > 1) {
            float min = Float.MAX_VALUE, max = -Float.MAX_VALUE;
            for (float p : points) { min = Math.min(min, p); max = Math.max(max, p); }
            if (max - min < 5) { max += 2.5f; min -= 2.5f; }
            paint.setStrokeWidth(3 * density);
            paint.setStyle(Paint.Style.STROKE);
            float prevX = 0, prevY = 0;
            for (int i = 0; i < points.size(); i++) {
                float x = 12 * density + (w - 24 * density) * i / (points.size() - 1);
                float y = 16 * density + (h - 42 * density) * (max - points.get(i)) / (max - min);
                if (i > 0) canvas.drawLine(prevX, prevY, x, y, paint);
                prevX = x; prevY = y;
            }
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(textColor);
            paint.setTextSize(12 * density);
            paint.setTextAlign(Paint.Align.LEFT);
            canvas.drawText(Math.round(max) + " dBm", 12 * density, 14 * density, paint);
            canvas.drawText(Math.round(min) + " dBm", 12 * density, h - 8 * density, paint);
        } else {
            paint.setColor(Color.GRAY);
            paint.setTextSize(14 * density);
            paint.setTextAlign(Paint.Align.CENTER);
            canvas.drawText("—", w / 2, h / 2, paint);
        }
    }
}
