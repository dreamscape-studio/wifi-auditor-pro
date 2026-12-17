package com.dreamscape.wifiauditor;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Path;
import android.view.View;

import java.util.List;

/**
 * Real-time channel spectrum graph for one band (parity stage 18).
 * Each observed AP is drawn as a trapezoid spanning its real channel
 * width, height from its real signal level. No decorative APs.
 */
public class SpectrumView extends View {
    private final List<ChannelVisuals.Span> spans;
    private final int lowMhz, highMhz, textColor;
    private final int[] palette;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

    public SpectrumView(Context context, List<ChannelVisuals.Span> spans, String band,
                        int[] palette, int textColor, String description) {
        super(context);
        this.spans = spans;
        int[] window = ChannelVisuals.bandWindowMhz(band);
        this.lowMhz = window[0];
        this.highMhz = Math.max(window[1], window[0] + 1);
        this.palette = palette;
        this.textColor = textColor;
        setContentDescription(description);
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        setMeasuredDimension(MeasureSpec.getSize(widthSpec),
                (int) (190 * getResources().getDisplayMetrics().density));
    }

    private float x(float mhz, float w, float pad) {
        return pad + (w - 2 * pad) * (mhz - lowMhz) / (float) (highMhz - lowMhz);
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float d = getResources().getDisplayMetrics().density;
        float w = getWidth(), h = getHeight();
        float pad = 14 * d, base = h - 30 * d, top = 18 * d;
        // Axis + channel ticks from real candidate channels.
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeWidth(1.5f * d);
        paint.setColor(textColor);
        canvas.drawLine(pad, base, w - pad, base, paint);
        paint.setStyle(Paint.Style.FILL);
        paint.setTextSize(11 * d);
        paint.setTextAlign(Paint.Align.CENTER);
        String band = spans.isEmpty() ? "" : spans.get(0).band();
        for (int ch : ChannelVisuals.candidateChannels(band)) {
            float cx = x(ChannelVisuals.centerMhz(band, ch), w, pad);
            if (cx < pad || cx > w - pad) continue;
            canvas.drawText(String.valueOf(ch), cx, h - 12 * d, paint);
            canvas.drawLine(cx, base, cx, base + 4 * d, paint);
        }
        // -30 dBm top, -90 dBm baseline.
        paint.setTextAlign(Paint.Align.LEFT);
        canvas.drawText("-30 dBm", pad, 12 * d, paint);
        if (spans.isEmpty()) {
            paint.setTextAlign(Paint.Align.CENTER);
            canvas.drawText("—", w / 2, h / 2, paint);
            return;
        }
        int i = 0;
        for (ChannelVisuals.Span s : spans) {
            float frac = Math.max(0f, Math.min(1f, (s.levelDbm + 90) / 60f));
            float yTop = base - (base - top) * frac;
            float xLow = x(s.lowMhz(), w, pad), xHigh = x(s.highMhz(), w, pad);
            float xC = x(s.centerMhz, w, pad);
            float shoulder = Math.max(2 * d, (xHigh - xLow) * 0.22f);
            int color = palette[i % palette.length];
            Path p = new Path();
            p.moveTo(xLow, base);
            p.lineTo(xLow + shoulder, yTop);
            p.lineTo(xHigh - shoulder, yTop);
            p.lineTo(xHigh, base);
            p.close();
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(color);
            paint.setAlpha(70);
            canvas.drawPath(p, paint);
            paint.setAlpha(255);
            paint.setStyle(Paint.Style.STROKE);
            paint.setStrokeWidth(2 * d);
            canvas.drawPath(p, paint);
            paint.setStyle(Paint.Style.FILL);
            if (frac > 0.25f && !s.ssid.isEmpty()) {
                paint.setColor(textColor);
                paint.setTextSize(10 * d);
                paint.setTextAlign(Paint.Align.CENTER);
                String label = s.ssid.length() > 10 ? s.ssid.substring(0, 10) : s.ssid;
                canvas.drawText(label, xC, Math.max(10 * d, yTop - 4 * d), paint);
            }
            i++;
        }
    }
}
