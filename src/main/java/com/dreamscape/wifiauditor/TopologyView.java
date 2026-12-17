package com.dreamscape.wifiauditor;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.view.View;

import java.util.ArrayList;
import java.util.List;

/**
 * Simple LAN topology: gateway at the center, responding hosts around it.
 * Observed facts only — position carries no meaning beyond membership.
 */
public final class TopologyView extends View {
    private final List<NetworkRecon.Host> hosts = new ArrayList<>();
    private int textColor = Color.WHITE;
    private int lineColor = Color.GRAY;
    private int gatewayColor = Color.rgb(64, 169, 255);
    private int selfColor = Color.rgb(0, 229, 190);
    private int hostColor = Color.rgb(169, 194, 214);
    private int riskyColor = Color.rgb(255, 128, 64);

    public TopologyView(Context context) {
        super(context);
        setContentDescription("Network topology map");
    }

    public void setHosts(List<NetworkRecon.Host> value, int text, int line) {
        hosts.clear();
        if (value != null) hosts.addAll(value);
        textColor = text;
        lineColor = line;
        requestLayout();
        invalidate();
    }

    @Override protected void onMeasure(int widthSpec, int heightSpec) {
        int width = MeasureSpec.getSize(widthSpec);
        int height = Math.max(dp(220), Math.min(dp(420), dp(120 + hosts.size() * 14)));
        setMeasuredDimension(width, height);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    @Override protected void onDraw(Canvas canvas) {
        super.onDraw(canvas);
        if (hosts.isEmpty()) return;
        float cx = getWidth() / 2f;
        float cy = getHeight() / 2f;
        float radius = Math.min(getWidth(), getHeight()) / 2f - dp(46);

        Paint line = new Paint(Paint.ANTI_ALIAS_FLAG);
        line.setColor(lineColor);
        line.setStrokeWidth(dp(1));
        Paint node = new Paint(Paint.ANTI_ALIAS_FLAG);
        Paint label = new Paint(Paint.ANTI_ALIAS_FLAG);
        label.setColor(textColor);
        label.setTextSize(dp(10));
        label.setTextAlign(Paint.Align.CENTER);

        NetworkRecon.Host gateway = null;
        List<NetworkRecon.Host> others = new ArrayList<>();
        for (NetworkRecon.Host host : hosts) {
            if (host.gateway && gateway == null) gateway = host;
            else others.add(host);
        }

        for (int i = 0; i < others.size(); i++) {
            double angle = (2 * Math.PI * i) / Math.max(1, others.size()) - Math.PI / 2;
            float x = cx + (float) (radius * Math.cos(angle));
            float y = cy + (float) (radius * Math.sin(angle));
            canvas.drawLine(cx, cy, x, y, line);
            NetworkRecon.Host host = others.get(i);
            node.setColor(host.self ? selfColor : hasRiskyPort(host) ? riskyColor : hostColor);
            canvas.drawCircle(x, y, dp(host.self ? 11 : 9), node);
            canvas.drawText(shortLabel(host), x, y + dp(24), label);
        }

        node.setColor(gatewayColor);
        canvas.drawCircle(cx, cy, dp(16), node);
        label.setTextSize(dp(11));
        canvas.drawText(gateway == null ? "LAN" : shortLabel(gateway), cx, cy + dp(32), label);
    }

    private boolean hasRiskyPort(NetworkRecon.Host host) {
        for (int port : host.openPorts) {
            FindingEngine.Severity severity = NetworkRecon.riskFor(port, host.gateway);
            if (severity == FindingEngine.Severity.CRITICAL
                    || severity == FindingEngine.Severity.HIGH) return true;
        }
        return false;
    }

    private String shortLabel(NetworkRecon.Host host) {
        String ip = host.ip;
        int dot = ip.lastIndexOf('.');
        String tail = dot >= 0 ? ip.substring(dot) : ip;
        return host.gateway ? "GW " + tail : host.self ? "ME " + tail : tail;
    }
}
