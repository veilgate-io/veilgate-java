package io.veilgate.servlet;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import com.fasterxml.jackson.databind.node.ObjectNode;

import io.veilgate.crypto.Records;
import io.veilgate.session.SyncSessionStore;
import jakarta.servlet.AsyncContext;
import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

/**
 * Buffers what the application writes (status and body) and, once it is done, answers the outer
 * request with ONE sealed record {@code {s, b}}: outer status 200, {@code application/octet-stream},
 * {@code Cache-Control: no-store}. Nothing reaches the client before {@link #seal()}.
 */
final class SealingResponse extends HttpServletResponseWrapper {

    /** Headers that describe the inner body; the outer response carries a record instead. */
    private static final Set<String> SWALLOWED = Set.of("content-length", "content-type", "content-encoding", "etag",
            "transfer-encoding");

    private final HttpServletResponse outer;
    private final SyncSessionStore store;
    private final String sid;
    private final byte[] s2c;
    private final long requestCounter;
    private final AtomicBoolean sealed = new AtomicBoolean();
    private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();

    private int status = 200;
    private String contentType;
    private String characterEncoding;
    private ServletOutputStream stream;
    private PrintWriter writer;

    SealingResponse(HttpServletResponse outer, SyncSessionStore store, String sid, byte[] s2c, long requestCounter) {
        super(outer);
        this.outer = outer;
        this.store = store;
        this.sid = sid;
        this.s2c = s2c;
        this.requestCounter = requestCounter;
    }

    boolean isSealed() { return sealed.get(); }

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
        if (body != null && body.length > 0) {
            Charset charset = forcedStatus > 0 ? StandardCharsets.UTF_8 : charset();
            out.set("b", VeilgateServletFilter.bodyNode(new String(body, charset)));
        }
        Long n = store.nextOutCounter(sid);
        if (n == null) {
            // The session vanished while the application was working: make the client handshake again.
            VeilgateServletFilter.writeJson(outer, 401, VeilgateServletFilter.JSON.createObjectNode().put("error", "pq_session"));
            return;
        }
        byte[] record = Records.seal(s2c, n, Records.responseAad(requestCounter), VeilgateServletFilter.JSON.writeValueAsBytes(out));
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
        outer.setHeader("Location", location);
    }

    // ---------------------------------------------------------------- headers

    @Override
    public void setHeader(String name, String value) {
        if (!swallow(name, value)) super.setHeader(name, value);
    }

    @Override
    public void addHeader(String name, String value) {
        if (!swallow(name, value)) super.addHeader(name, value);
    }

    @Override
    public void setIntHeader(String name, int value) {
        if (!swallow(name, null)) super.setIntHeader(name, value);
    }

    @Override
    public void addIntHeader(String name, int value) {
        if (!swallow(name, null)) super.addIntHeader(name, value);
    }

    @Override
    public void setDateHeader(String name, long date) {
        if (!swallow(name, null)) super.setDateHeader(name, date);
    }

    @Override
    public void addDateHeader(String name, long date) {
        if (!swallow(name, null)) super.addDateHeader(name, date);
    }

    private boolean swallow(String name, String value) {
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        if (!SWALLOWED.contains(lower)) return false;
        if (lower.equals("content-type") && value != null) setContentType(value);
        return true;
    }

    @Override
    public boolean containsHeader(String name) {
        return "content-type".equalsIgnoreCase(name) ? contentType != null : super.containsHeader(name);
    }

    @Override
    public String getHeader(String name) {
        return "content-type".equalsIgnoreCase(name) ? contentType : super.getHeader(name);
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
