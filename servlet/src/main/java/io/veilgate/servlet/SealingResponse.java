package io.veilgate.servlet;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import com.fasterxml.jackson.databind.node.ObjectNode;

import io.veilgate.crypto.Channels;
import io.veilgate.crypto.Records;
import io.veilgate.session.SyncSessionStore;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

/**
 * Buffers what the application writes (status, headers and body) and, once it is done, answers the
 * outer request with ONE sealed record {@code {s, b, h}}: outer status 200,
 * {@code application/octet-stream}, {@code Cache-Control: no-store}. The application's headers travel
 * inside the record; only the configured outer headers (by default {@code Set-Cookie}) and CORS
 * headers are copied to the outer response. Nothing reaches the client before {@link #seal()}.
 */
final class SealingResponse extends HttpServletResponseWrapper {

    /** Headers that describe the inner hop: neither carried in the record nor copied outside. */
    private static final Set<String> HOP = Set.of("content-length", "transfer-encoding", "content-encoding", "connection",
            "keep-alive", "trailer");
    private static final DateTimeFormatter HTTP_DATE = DateTimeFormatter.RFC_1123_DATE_TIME.withZone(ZoneOffset.UTC);

    private final HttpServletResponse outer;
    private final SyncSessionStore store;
    private final String sid;
    private final byte[] s2c;
    private final long requestCounter;
    private final int pad;
    private final boolean errorCodes;
    private volatile boolean compress;
    private final Set<String> outerHeaders;
    /** The application's response headers, lower-case name to values, in the order they were set. */
    private final Map<String, List<String>> headers = new LinkedHashMap<>();
    private final AtomicBoolean sealed = new AtomicBoolean();
    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();

    private int status = 200;
    private String contentType;
    private String characterEncoding;
    private ServletOutputStream stream;
    private PrintWriter writer;

    /**
     * @param pad          padding block of the record plaintext in bytes (0: none)
     * @param outerHeaders lower-case names of the headers that stay on the outer response
     */
    SealingResponse(HttpServletResponse outer, SyncSessionStore store, String sid, byte[] s2c, long requestCounter,
            int pad, Set<String> outerHeaders, boolean errorCodes) {
        super(outer);
        this.errorCodes = errorCodes;
        this.pad = pad;
        this.outerHeaders = outerHeaders;
        this.outer = outer;
        this.store = store;
        this.sid = sid;
        this.s2c = s2c;
        this.requestCounter = requestCounter;
    }

    boolean isSealed() { return sealed.get(); }

    /** Whether the response may be compressed before it is sealed (the client can read it, the path allows it). */
    void compress(boolean on) { this.compress = on; }

    // ---------------------------------------------------------------- sealing

    /** Seal the buffered status and body. Does nothing when already sealed. */
    void seal() throws IOException { seal(-1, null); }

    /** The application threw: drop what it wrote and answer 500 inside the tunnel. */
    void fail() throws IOException { seal(500, VeilgateServletFilter.errorBody(reason(500))); }

    /** @param forcedStatus inner status, or -1 to use what the application set (then its buffered body is used) */
    synchronized void seal(int forcedStatus, byte[] forcedBody) throws IOException {
        if (sealed.get()) return;
        if (writer != null) writer.flush();          // before the flag flips: writes after sealing are dropped
        if (!sealed.compareAndSet(false, true)) return;
        byte[] body = forcedStatus > 0 ? forcedBody : buffer.toByteArray();
        ObjectNode out = VeilgateServletFilter.JSON.createObjectNode();
        out.put("s", forcedStatus > 0 ? forcedStatus : status);
        byte[] raw = null;
        if (body != null && body.length > 0) {
            if (forcedStatus > 0) {
                out.set("b", VeilgateServletFilter.bodyNode(new String(body, StandardCharsets.UTF_8)));
            } else {
                // JSON as its value, text as a string; a file, an image or text in another charset as the bytes themselves.
                Records.BodyKind kind = StandardCharsets.UTF_8.equals(charset()) ? Records.bodyKind(contentType, body) : Records.BodyKind.BYTES;
                String text = kind == Records.BodyKind.BYTES ? null : new String(body, StandardCharsets.UTF_8);
                if (kind == Records.BodyKind.JSON) out.set("b", VeilgateServletFilter.bodyNode(text));
                else if (kind == Records.BodyKind.TEXT) out.put("b", text);
                else raw = body;
            }
        }
        if (forcedStatus <= 0) {
            ObjectNode h = VeilgateServletFilter.JSON.createObjectNode();
            if (contentType != null) h.put("content-type", contentTypeHeader());
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                String name = e.getKey();
                List<String> values = e.getValue();
                if (outerHeaders.contains(name) || name.equals("vary") || name.startsWith("access-control-")) {
                    for (String v : values) outer.addHeader(name, v);
                } else if (values.size() == 1) {
                    h.put(name, values.get(0));
                } else if (!values.isEmpty()) {
                    values.forEach(h.putArray(name)::add);
                }
            }
            if (!h.isEmpty()) out.set("h", h);
        }
        Long n = store.nextOutCounter(sid);
        if (n == null) {
            // The session vanished while the application was working: make the client handshake again.
            if (errorCodes) VeilgateServletFilter.writeJson(outer, 401, VeilgateServletFilter.JSON.createObjectNode().put("error", "pq_session"));
            else VeilgateServletFilter.bare(outer, 401);
            return;
        }
        byte[] plain = VeilgateServletFilter.JSON.writeValueAsBytes(out);
        if (raw != null) plain = Records.frame(plain, raw);
        if (compress) plain = Records.deflate(plain);
        byte[] record = Records.seal(s2c, n, Records.responseAad(requestCounter), Channels.padJson(plain, pad));
        outer.setStatus(200);
        outer.setContentType("application/octet-stream");
        outer.setContentLength(record.length);
        outer.setHeader("Cache-Control", "no-store");
        outer.getOutputStream().write(record);
        outer.flushBuffer();
    }

    /**
     * Wraps the container's AsyncContext so that {@code complete()} seals first. A handler that ends
     * with {@code dispatch()} is sealed by the filter on the ASYNC re-dispatch; the listener is the
     * fallback for a filter that is not mapped for that dispatcher type.
     */
    AsyncContext track(AsyncContext context) {
        context.addListener(new AsyncListener() {
            @Override
            public void onComplete(AsyncEvent event) {
                try {
                    if (!sealed.get() && !outer.isCommitted()) seal();
                } catch (IOException | RuntimeException ignored) {
                    // too late to answer: the container already closed the response
                }
            }

            @Override
            public void onTimeout(AsyncEvent event) {}

            @Override
            public void onError(AsyncEvent event) {}

            @Override
            public void onStartAsync(AsyncEvent event) {
                event.getAsyncContext().addListener(this);
            }
        });
        return new TunnelAsyncContext(context, this);
    }

    // ---------------------------------------------------------------- status

    @Override
    public void setStatus(int sc) { if (!sealed.get()) status = sc; }

    @Override
    public int getStatus() { return status; }

    @Override
    public void sendError(int sc) throws IOException { sendError(sc, null); }

    @Override
    public void sendError(int sc, String msg) throws IOException {
        if (sealed.get()) throw new IllegalStateException("response already committed");
        resetBuffer();
        status = sc;
        contentType = "application/json";
        characterEncoding = null;
        buffer.writeBytes(VeilgateServletFilter.errorBody(msg == null || msg.isBlank() ? reason(sc) : msg));
    }

    @Override
    public void sendRedirect(String location) throws IOException { sendRedirect(location, 302, true); }

    /** Servlet 6.1 signature; declared without {@code @Override} so the class also loads on Servlet 6.0. */
    public void sendRedirect(String location, int sc, boolean clearBuffer) throws IOException {
        if (sealed.get()) throw new IllegalStateException("response already committed");
        if (clearBuffer) resetBuffer();
        status = sc;
        setHeader("Location", location);
    }

    // ---------------------------------------------------------------- headers

    @Override
    public void setHeader(String name, String value) { put(name, value, true); }

    @Override
    public void addHeader(String name, String value) { put(name, value, false); }

    @Override
    public void setIntHeader(String name, int value) { put(name, Integer.toString(value), true); }

    @Override
    public void addIntHeader(String name, int value) { put(name, Integer.toString(value), false); }

    @Override
    public void setDateHeader(String name, long date) { put(name, HTTP_DATE.format(Instant.ofEpochMilli(date)), true); }

    @Override
    public void addDateHeader(String name, long date) { put(name, HTTP_DATE.format(Instant.ofEpochMilli(date)), false); }

    @Override
    public void addCookie(Cookie cookie) { put("Set-Cookie", render(cookie), false); }

    private synchronized void put(String name, String value, boolean replace) {
        if (name == null || sealed.get()) return;
        String lower = name.toLowerCase(Locale.ROOT);
        if (HOP.contains(lower)) return;
        if (lower.equals("content-type")) {
            setContentType(value);
        } else if (value == null) {
            if (replace) headers.remove(lower);
        } else {
            List<String> values = headers.computeIfAbsent(lower, k -> new ArrayList<>(1));
            if (replace) values.clear();
            values.add(value);
        }
    }

    /** {@code name=value; Attribute=value; Flag}: what a container writes for {@link #addCookie}. */
    private static String render(Cookie cookie) {
        StringBuilder sb = new StringBuilder(cookie.getName()).append('=').append(cookie.getValue() == null ? "" : cookie.getValue());
        for (Map.Entry<String, String> a : cookie.getAttributes().entrySet()) {
            String v = a.getValue();
            if (v == null || v.equalsIgnoreCase("false")) continue;
            sb.append("; ").append(a.getKey());
            if (!v.isEmpty() && !v.equalsIgnoreCase("true")) sb.append('=').append(v);
        }
        return sb.toString();
    }

    private String contentTypeHeader() {
        if (characterEncoding == null || contentType.toLowerCase(Locale.ROOT).contains("charset=")) return contentType;
        return contentType + ";charset=" + characterEncoding;
    }

    @Override
    public synchronized boolean containsHeader(String name) {
        return "content-type".equalsIgnoreCase(name) ? contentType != null : headers.containsKey(name.toLowerCase(Locale.ROOT));
    }

    @Override
    public synchronized String getHeader(String name) {
        if ("content-type".equalsIgnoreCase(name)) return contentType;
        List<String> values = headers.get(name.toLowerCase(Locale.ROOT));
        return values == null || values.isEmpty() ? null : values.get(0);
    }

    @Override
    public synchronized Collection<String> getHeaders(String name) {
        if ("content-type".equalsIgnoreCase(name)) return contentType == null ? List.of() : List.of(contentType);
        List<String> values = headers.get(name.toLowerCase(Locale.ROOT));
        return values == null ? List.of() : List.copyOf(values);
    }

    @Override
    public synchronized Collection<String> getHeaderNames() {
        List<String> names = new ArrayList<>(headers.keySet());
        if (contentType != null) names.add("content-type");
        return names;
    }

    @Override
    public void setContentType(String type) { contentType = type; }

    @Override
    public String getContentType() { return contentType; }

    @Override
    public void setCharacterEncoding(String encoding) { characterEncoding = encoding; }

    /** UTF-8 unless the application chose another encoding: the record carries text as UTF-8 JSON anyway. */
    @Override
    public String getCharacterEncoding() { return charset().name(); }

    @Override
    public void setContentLength(int len) {}

    @Override
    public void setContentLengthLong(long len) {}

    @Override
    public void setLocale(Locale locale) {}

    private Charset charset() {
        String name = characterEncoding != null ? characterEncoding : TunnelRequest.charsetOf(contentType);
        if (name != null) {
            try {
                return Charset.forName(name);
            } catch (IllegalArgumentException ignored) {
                // unknown charset: fall back
            }
        }
        return StandardCharsets.UTF_8;
    }

    // ---------------------------------------------------------------- body

    @Override
    public ServletOutputStream getOutputStream() {
        if (writer != null) throw new IllegalStateException("getWriter() has already been called for this response");
        if (stream == null) {
            stream = new ServletOutputStream() {
                @Override
                public void write(int b) { if (!sealed.get()) buffer.write(b); }

                @Override
                public void write(byte[] b, int off, int len) { if (!sealed.get()) buffer.write(b, off, len); }

                @Override
                public boolean isReady() { return true; }

                @Override
                public void setWriteListener(WriteListener listener) {
                    try {
                        listener.onWritePossible();
                    } catch (IOException e) {
                        listener.onError(e);
                    }
                }
            };
        }
        return stream;
    }

    @Override
    public PrintWriter getWriter() {
        if (stream != null) throw new IllegalStateException("getOutputStream() has already been called for this response");
        if (writer == null) {
            writer = new PrintWriter(new OutputStreamWriter(new java.io.FilterOutputStream(buffer) {
                @Override
                public void write(byte[] b, int off, int len) { if (!sealed.get()) buffer.write(b, off, len); }

                @Override
                public void write(int b) { if (!sealed.get()) buffer.write(b); }

                @Override
                public void close() {}
            }, charset())) {
                // Containers close the writer after a forward; an asynchronous handler may still write afterwards.
                @Override
                public void close() { flush(); }
            };
        }
        return writer;
    }

    @Override
    public void flushBuffer() { if (writer != null) writer.flush(); }

    @Override
    public boolean isCommitted() { return sealed.get(); }

    @Override
    public void reset() {
        resetBuffer();
        headers.clear();
        status = 200;
        contentType = null;
        characterEncoding = null;
    }

    @Override
    public void resetBuffer() {
        if (sealed.get()) throw new IllegalStateException("response already committed");
        if (writer != null) writer.flush();
        buffer.reset();
    }

    @Override
    public void setBufferSize(int size) {}

    @Override
    public int getBufferSize() { return 8192; }

    private static String reason(int status) {
        return switch (status) {
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 406 -> "Not Acceptable";
            case 408 -> "Request Timeout";
            case 409 -> "Conflict";
            case 413 -> "Payload Too Large";
            case 415 -> "Unsupported Media Type";
            case 429 -> "Too Many Requests";
            case 500 -> "Internal Server Error";
            case 501 -> "Not Implemented";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            case 504 -> "Gateway Timeout";
            default -> "error";
        };
    }
}
