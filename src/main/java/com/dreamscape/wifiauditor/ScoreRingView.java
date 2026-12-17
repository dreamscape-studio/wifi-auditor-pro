package com.dreamscape.wifiauditor;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RectF;
import android.view.View;

/** Circular security score with accessible description. */
public class ScoreRingView extends View {
    private final int score;
    private final int color;
    private final int trackColor;
    private final int textColor;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

    public ScoreRingView(Context context, int score, int color, int trackColor,
                         int textColor, String description) {
        super(context);
        this.score = Math.max(0, Math.min(100, score));
        this.color = color;
        this.trackColor = trackColor;
        this.textColor = textColor;
        setContentDescription(description);
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        int size = (int) (92 * getResources().getDisplayMetrics().density);
        setMeasuredDimension(size, size);
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float density = getResources().getDisplayMetrics().density;
        float stroke = 10 * density;
        RectF rect = new RectF(stroke, stroke, getWidth() - stroke, getHeight() - stroke);
        paint.setStyle(Paint.Style.STROKE);
        paint.setStrokeCap(Paint.Cap.ROUND);
        paint.setStrokeWidth(stroke);
        paint.setColor(trackColor);
        canvas.drawArc(rect, -90, 360, false, paint);
        paint.setColor(color);
        canvas.drawArc(rect, -90, 360f * score / 100f, false, paint);
        paint.setStyle(Paint.Style.FILL);
        paint.setColor(textColor);
        paint.setTextAlign(Paint.Align.CENTER);
        paint.setTextSize(24 * density);
        paint.setFakeBoldText(true);
        canvas.drawText(String.valueOf(score), getWidth() / 2f,
                getHeight() / 2f + 4 * density, paint);
        paint.setFakeBoldText(false);
        paint.setTextSize(11 * density);
        canvas.drawText("/100", getWidth() / 2f, getHeight() / 2f + 20 * density, paint);
    }
}
