package com.dreamscape.wifiauditor;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.View;

import java.util.List;

/**
 * Coverage heatmap grid from site-survey places (parity stage 18).
 * Cells are user-named places in first-seen order, coloured by measured
 * average level. This is a labelled grid, not a floor plan.
 */
public class HeatmapView extends View {
    private final List<ChannelVisuals.Cell> cells;
    private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
    // Excellent / good / weak / very poor.
    private static final int[] BUCKET_COLORS = {
            Color.rgb(46, 160, 67), Color.rgb(120, 190, 60),
            Color.rgb(230, 160, 30), Color.rgb(210, 60, 50)};

    public HeatmapView(Context context, List<ChannelVisuals.Cell> cells, String description) {
        super(context);
        this.cells = cells;
        setContentDescription(description);
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        int cols = ChannelVisuals.gridColumns(cells.size());
        int rows = Math.max(1, (cells.size() + cols - 1) / cols);
        setMeasuredDimension(MeasureSpec.getSize(widthSpec),
                (int) (rows * 74 * getResources().getDisplayMetrics().density));
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        float d = getResources().getDisplayMetrics().density;
        if (cells.isEmpty()) {
            paint.setColor(Color.GRAY);
            paint.setTextSize(14 * d);
            paint.setTextAlign(Paint.Align.CENTER);
            canvas.drawText("—", getWidth() / 2f, getHeight() / 2f, paint);
            return;
        }
        int cols = ChannelVisuals.gridColumns(cells.size());
        float gap = 6 * d;
        float cellW = (getWidth() - gap * (cols + 1)) / cols;
        float cellH = 68 * d;
        paint.setTextAlign(Paint.Align.CENTER);
        for (int i = 0; i < cells.size(); i++) {
            ChannelVisuals.Cell c = cells.get(i);
            float left = gap + (i % cols) * (cellW + gap);
            float top = gap + (i / cols) * (cellH + gap);
            paint.setStyle(Paint.Style.FILL);
            paint.setColor(BUCKET_COLORS[c.bucket]);
            paint.setAlpha(215);
            canvas.drawRoundRect(left, top, left + cellW, top + cellH, 10 * d, 10 * d, paint);
            paint.setAlpha(255);
            paint.setColor(Color.WHITE);
            paint.setFakeBoldText(true);
            paint.setTextSize(13 * d);
            String name = c.location.length() > 14 ? c.location.substring(0, 14) : c.location;
            canvas.drawText(name, left + cellW / 2, top + 26 * d, paint);
            paint.setFakeBoldText(false);
            paint.setTextSize(12 * d);
            canvas.drawText(c.avgLevel + " dBm • " + c.samples, left + cellW / 2, top + 48 * d, paint);
        }
    }
}
