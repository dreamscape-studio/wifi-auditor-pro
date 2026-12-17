package com.dreamscape.wifiauditor;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Non-destructive router/network checks for the authorized network:
 * DNS resolver behavior, HTTP security headers on the gateway admin
 * service, and TLS certificate/protocol facts. No credentials are sent,
 * no authentication is attempted, and response data is size-capped and
 * treated as untrusted input.
 */
public final class AuditChecks {
    private AuditChecks() {}

    // ---------- DNS (pure packet logic, unit tested) ----------

    public static byte[] buildDnsQuery(int id, String hostname) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write((id >> 8) & 0xff); out.write(id & 0xff);
        out.write(0x01); out.write(0x00); // recursion desired
        out.write(0); out.write(1);       // QDCOUNT
        out.write(0); out.write(0);
        out.write(0); out.write(0);
        out.write(0); out.write(0);
        for (String label : hostname.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        out.write(0);
        out.write(0); out.write(1); // QTYPE A
        out.write(0); out.write(1); // QCLASS IN
        return out.toByteArray();
    }

    public static final class DnsResult {
        public boolean answered;
        public int rcode = -1;
        public boolean recursionAvailable;
        public final List<String> addresses = new ArrayList<>();
        public long responseMs = -1;
        public String server = "";
    }

    public static DnsResult parseDnsResponse(byte[] data, int length) {
        DnsResult result = new DnsResult();
        if (data == null || length < 12) return result;
        int flags = ((data[2] & 0xff) << 8) | (data[3] & 0xff);
        if ((flags & 0x8000) == 0) return result; // not a response
        result.answered = true;
        result.rcode = flags & 0x000f;
        result.recursionAvailable = (flags & 0x0080) != 0;
        int questions = ((data[4] & 0xff) << 8) | (data[5] & 0xff);
        int answers = ((data[6] & 0xff) << 8) | (data[7] & 0xff);
        int pos = 12;
        for (int i = 0; i < questions; i++) {
            pos = skipName(data, length, pos);
            if (pos < 0 || pos + 4 > length) return result;
            pos += 4;
        }
        for (int i = 0; i < answers; i++) {
            pos = skipName(data, length, pos);
            if (pos < 0 || pos + 10 > length) return result;
            int type = ((data[pos] & 0xff) << 8) | (data[pos + 1] & 0xff);
            int rdLength = ((data[pos + 8] & 0xff) << 8) | (data[pos + 9] & 0xff);
            pos += 10;
            if (pos + rdLength > length) return result;
            if (type == 1 && rdLength == 4) {
                result.addresses.add((data[pos] & 0xff) + "." + (data[pos + 1] & 0xff)
                        + "." + (data[pos + 2] & 0xff) + "." + (data[pos + 3] & 0xff));
            }
            pos += rdLength;
        }
        return result;
    }

    private static int skipName(byte[] data, int length, int pos) {
        while (pos < length) {
            int len = data[pos] & 0xff;
            if (len == 0) return pos + 1;
            if ((len & 0xc0) == 0xc0) return pos + 2; // compression pointer
            pos += len + 1;
        }
        return -1;
    }

    /** One A-record query to the configured resolver. User-initiated only. */
    public static DnsResult checkDns(String serverIp, String hostname) {
        DnsResult result = new DnsResult();
        result.server = serverIp == null ? "" : serverIp;
        if (serverIp == null || serverIp.isEmpty() || "0.0.0.0".equals(serverIp)) return result;
        DatagramSocket socket = null;
        try {
            socket = new DatagramSocket();
            socket.setSoTimeout(2000);
            byte[] query = buildDnsQuery(0x5741, hostname);
            DatagramPacket packet = new DatagramPacket(query, query.length,
                    InetAddress.getByName(serverIp), 53);
            long start = System.currentTimeMillis();
            socket.send(packet);
            byte[] buffer = new byte[1024];
            DatagramPacket response = new DatagramPacket(buffer, buffer.length);
            socket.receive(response);
            DnsResult parsed = parseDnsResponse(response.getData(), response.getLength());
            parsed.server = serverIp;
            parsed.responseMs = System.currentTimeMillis() - start;
            return parsed;
        } catch (Exception e) {
            return result;
        } finally {
            if (socket != null) socket.close();
        }
    }

    // ---------- HTTP headers (pure parsing, unit tested) ----------

    public static Map<String, String> parseHttpHeaders(String raw) {
        Map<String, String> headers = new LinkedHashMap<>();
        if (raw == null) return headers;
        String[] lines = raw.split("\\r?\\n");
        for (int i = 0; i < lines.length; i++) {
            String line = lines[i];
            if (line.isEmpty()) break;
            if (i == 0 && line.startsWith("HTTP/")) {
                headers.put(":status", line.trim());
                continue;
            }
            int colon = line.indexOf(':');
            if (colon > 0) {
                headers.put(line.substring(0, colon).trim().toLowerCase(java.util.Locale.US),
                        line.substring(colon + 1).trim());
            }
        }
        return headers;
    }

    /** Security headers expected on an admin web service. */
    public static List<String> missingSecurityHeaders(Map<String, String> headers) {
        List<String> missing = new ArrayList<>();
        if (!headers.containsKey("x-content-type-options")) missing.add("X-Content-Type-Options");
        if (!headers.containsKey("x-frame-options")
                && !headers.containsKey("content-security-policy")) {
            missing.add("X-Frame-Options / Content-Security-Policy");
        }
        if (!headers.containsKey("cache-control")) missing.add("Cache-Control");
        return missing;
    }

    public static final class HttpResult {
        public boolean answered;
        public String statusLine = "";
        public String server = "";
        public final List<String> missingHeaders = new ArrayList<>();
        public String target = "";
    }

    /** Single HEAD request to an authorized admin service. No credentials. */
    public static HttpResult checkHttp(String ip, int port) {
        HttpResult result = new HttpResult();
        result.target = ip + ":" + port;
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(ip, port), 1500);
            socket.setSoTimeout(2000);
            OutputStream out = socket.getOutputStream();
            String request = "HEAD / HTTP/1.0\r\nHost: " + ip + "\r\nConnection: close\r\n\r\n";
            out.write(request.getBytes(StandardCharsets.US_ASCII));
            out.flush();
            InputStream in = socket.getInputStream();
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            byte[] chunk = new byte[1024];
            int read;
            while (buffer.size() < 8192 && (read = in.read(chunk)) > 0) {
                buffer.write(chunk, 0, Math.min(read, 8192 - buffer.size()));
                if (buffer.toString("ISO-8859-1").contains("\r\n\r\n")) break;
            }
            String raw = buffer.toString("ISO-8859-1");
            Map<String, String> headers = parseHttpHeaders(raw);
            result.answered = headers.containsKey(":status");
            result.statusLine = headers.containsKey(":status") ? headers.get(":status") : "";
            result.server = headers.containsKey("server") ? headers.get("server") : "";
            result.missingHeaders.addAll(missingSecurityHeaders(headers));
        } catch (Exception ignored) {
            // Unanswered is reported as such, never guessed.
        } finally {
            try { socket.close(); } catch (Exception ignored) {}
        }
        return result;
    }

    // ---------- TLS facts ----------

    public static final class TlsResult {
        public boolean answered;
        public String protocol = "";
        public String cipher = "";
        public String subject = "";
        public String issuer = "";
        public boolean selfSigned;
        public boolean expired;
        public String notAfter = "";
        public String target = "";
    }

    /**
     * TLS handshake solely to read certificate/protocol facts. A permissive
     * trust manager is used so self-signed router certificates can be
     * inspected; no application data or credentials are ever sent.
     */
    public static TlsResult checkTls(String ip, int port) {
        TlsResult result = new TlsResult();
        result.target = ip + ":" + port;
        SSLSocket socket = null;
        try {
            TrustManager[] trustAll = new TrustManager[]{new X509TrustManager() {
                @Override public void checkClientTrusted(X509Certificate[] chain, String auth) {}
                @Override public void checkServerTrusted(X509Certificate[] chain, String auth) {}
                @Override public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }};
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(null, trustAll, new java.security.SecureRandom());
            socket = (SSLSocket) context.getSocketFactory().createSocket();
            socket.connect(new InetSocketAddress(ip, port), 2000);
            socket.setSoTimeout(2500);
            socket.startHandshake();
            result.answered = true;
            result.protocol = socket.getSession().getProtocol();
            result.cipher = socket.getSession().getCipherSuite();
            Certificate[] certs = socket.getSession().getPeerCertificates();
            if (certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate cert = (X509Certificate) certs[0];
                result.subject = cert.getSubjectX500Principal().getName();
                result.issuer = cert.getIssuerX500Principal().getName();
                result.selfSigned = result.subject.equals(result.issuer);
                result.notAfter = cert.getNotAfter().toString();
                result.expired = cert.getNotAfter().before(new Date());
            }
        } catch (Exception ignored) {
            // Reported as unanswered; never guessed.
        } finally {
            if (socket != null) {
                try { socket.close(); } catch (Exception ignored) {}
            }
        }
        return result;
    }

    /** True for TLS versions that should no longer be used. */
    public static boolean weakTlsProtocol(String protocol) {
        if (protocol == null) return false;
        String p = protocol.toUpperCase(java.util.Locale.US);
        return p.contains("SSLV") || p.equals("TLSV1") || p.equals("TLSV1.0")
                || p.equals("TLSV1.1");
    }

    // ---------- Findings ----------

    public static List<FindingEngine.Finding> findingsFor(DnsResult dns, HttpResult http,
                                                          TlsResult tls, boolean redact) {
        List<FindingEngine.Finding> out = new ArrayList<>();
        if (dns != null && !dns.server.isEmpty()) {
            String who = redact ? "[DNS hidden]" : dns.server;
            if (!dns.answered) {
                out.add(new FindingEngine.Finding(FindingEngine.Severity.MEDIUM,
                        "خادم DNS لا يرد", "DNS server does not answer",
                        who + " • no response to A query",
                        "تحقق من إعداد DNS في الراوتر؛ استخدم مزودًا موثوقًا وفعّل DNS-over-HTTPS في المتصفح إن أمكن.",
                        "Check the router DNS setting; use a trusted resolver and enable DNS-over-HTTPS in the browser if possible.",
                        "No single CVE — resolver configuration")
                        .withConfidenceImpact("عالية", "High",
                                "تصفح بطيء أو فاشل، واحتمال تحويل لخوادم غير موثوقة.",
                                "Slow or failing browsing, possible redirection to untrusted resolvers."));
            } else if (dns.rcode != 0) {
                out.add(new FindingEngine.Finding(FindingEngine.Severity.LOW,
                        "DNS يرد بخطأ", "DNS returns an error",
                        who + " • rcode=" + dns.rcode,
                        "راجع إعداد DNS في الراوتر وحدّث البرنامج الثابت.",
                        "Review the router DNS setting and update firmware.",
                        "No single CVE — resolver configuration")
                        .withConfidenceImpact("عالية", "High",
                                "فشل حل أسماء متقطع.",
                                "Intermittent name-resolution failures."));
            }
        }
        if (http != null && http.answered && !http.missingHeaders.isEmpty()) {
            String who = redact ? "[IP hidden]" : http.target;
            out.add(new FindingEngine.Finding(FindingEngine.Severity.LOW,
                    "ترويسات أمان HTTP مفقودة في خدمة الإدارة",
                    "Missing HTTP security headers on admin service",
                    who + " • " + http.statusLine
                            + (http.server.isEmpty() ? "" : " • Server: " + http.server)
                            + " • missing: " + join(http.missingHeaders),
                    "حدّث البرنامج الثابت للراوتر؛ وإن أمكن عطّل إدارة HTTP واكتفِ بـ HTTPS.",
                    "Update router firmware; if possible disable HTTP administration and keep HTTPS only.",
                    "No single CVE — web hardening class")
                    .withConfidenceImpact("عالية", "High",
                            "تسهيل هجمات تأطير/تخزين مؤقت على صفحة الإدارة داخل الشبكة.",
                            "Easier framing/caching attacks against the admin page inside the LAN."));
        }
        if (tls != null && tls.answered) {
            String who = redact ? "[IP hidden]" : tls.target;
            if (tls.expired) {
                out.add(new FindingEngine.Finding(FindingEngine.Severity.MEDIUM,
                        "شهادة TLS منتهية", "Expired TLS certificate",
                        who + " • " + tls.protocol + " • expired " + tls.notAfter,
                        "حدّث البرنامج الثابت أو جدّد الشهادة؛ لا تدخل كلمة مرور الإدارة عبر اتصال غير موثوق.",
                        "Update firmware or renew the certificate; do not enter the admin password over an untrusted connection.",
                        "No single CVE — certificate hygiene")
                        .withConfidenceImpact("عالية", "High",
                                "تحذيرات متصفح وصعوبة تمييز الصفحة الحقيقية من المزيفة.",
                                "Browser warnings and difficulty telling the real page from a fake."));
            }
            if (weakTlsProtocol(tls.protocol)) {
                out.add(new FindingEngine.Finding(FindingEngine.Severity.MEDIUM,
                        "بروتوكول TLS قديم", "Legacy TLS protocol",
                        who + " • " + tls.protocol + " • " + tls.cipher,
                        "حدّث الجهاز وفعّل TLS 1.2 على الأقل.",
                        "Update the device and enable TLS 1.2 or newer.",
                        "No single CVE — deprecated protocol class")
                        .withConfidenceImpact("عالية", "High",
                                "تشفير أضعف لاتصال الإدارة.",
                                "Weaker encryption for the admin connection."));
            }
            if (tls.selfSigned && !tls.expired) {
                out.add(new FindingEngine.Finding(FindingEngine.Severity.LOW,
                        "شهادة TLS ذاتية التوقيع", "Self-signed TLS certificate",
                        who + " • " + tls.subject,
                        "طبيعي في كثير من الراوترات؛ تحقق من بصمة الشهادة عند أول اتصال ولا تتجاهل تغيّرها لاحقًا.",
                        "Common on routers; verify the certificate fingerprint on first connection and do not ignore later changes.",
                        "No single CVE — certificate hygiene")
                        .withConfidenceImpact("عالية", "High",
                                "لا تحقق تلقائي من هوية صفحة الإدارة.",
                                "No automatic verification of the admin page identity."));
            }
        }
        return out;
    }

    private static String join(List<String> items) {
        StringBuilder b = new StringBuilder();
        for (String item : items) {
            if (b.length() > 0) b.append(", ");
            b.append(item);
        }
        return b.toString();
    }

    public static String reportSection(DnsResult dns, HttpResult http, TlsResult tls,
                                       boolean arabic, boolean redact) {
        StringBuilder b = new StringBuilder();
        b.append("\n").append(arabic ? "فحوص الراوتر" : "Router checks").append(":\n");
        if (dns != null && !dns.server.isEmpty()) {
            b.append("• DNS ").append(redact ? "[hidden]" : dns.server).append(": ")
                    .append(dns.answered
                            ? (arabic ? "يرد" : "answers") + " rcode=" + dns.rcode
                                    + " " + dns.responseMs + "ms " + dns.addresses
                            : (arabic ? "لا رد" : "no answer")).append("\n");
        }
        if (http != null) {
            b.append("• HTTP ").append(redact ? "[hidden]" : http.target).append(": ")
                    .append(http.answered ? http.statusLine
                            + (http.server.isEmpty() ? "" : " • Server: " + http.server)
                            + " • missing headers: " + join(http.missingHeaders)
                            : (arabic ? "لا رد" : "no answer")).append("\n");
        }
        if (tls != null) {
            b.append("• TLS ").append(redact ? "[hidden]" : tls.target).append(": ")
                    .append(tls.answered ? tls.protocol + " • " + tls.cipher
                            + " • " + (tls.selfSigned ? "self-signed" : tls.issuer)
                            + " • expires " + tls.notAfter
                            : (arabic ? "لا رد" : "no answer")).append("\n");
        }
        return b.toString();
    }
}
