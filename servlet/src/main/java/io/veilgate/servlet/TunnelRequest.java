package io.veilgate.servlet;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import com.fasterxml.jackson.databind.JsonNode;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletMapping;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;

/**
 * The request that travelled inside the tunnel, presented as an ordinary servlet request: method,
 * path, query string, parameters, headers and body are those of the inner {@code {m,p,b,h}} message.
 * Everything else (remote address, scheme, attributes, session…) is the outer request's.
 */
final class TunnelRequest extends HttpServletRequestWrapper {

    /** Outer headers that describe the record, not the inner request. */
    private static final Set<String> OUTER_ONLY = Set.of("content-length", "content-type",
            "transfer-encoding", "accept-encoding");
    /** Headers a tunnelled request may not set: they describe the outer hop. */
    private static final Set<String> HOP_HEADERS = Set.of("host", "content-length", "transfer-encoding", "connection",
            "accept-encoding");
    private static final String PATH_CHARS = "-._~!$&'()*+,;=:@/%";
    private static final String QUERY_CHARS = PATH_CHARS + "?";

    private final SealingResponse response;
    private final String method;
    private final String dispatchPath;
    /** The configured session header (lower-cased): an outer-only header; empty when the session id travels in the body. */
    private final String sessionHeaderLower;
    private final Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
    private final byte[] body;
    /** true: path questions are answered by the container, which re-mapped the request on forward. */
    private final boolean forward;

    private String requestUri;
    private String servletPath;
    private String pathInfo;
    private String queryString;
    private HttpServletMapping mapping;
    private boolean frozen;
    private String characterEncoding;
    private Map<String, String[]> parameters;
    private ServletInputStream stream;
    private BufferedReader reader;
    private AsyncContext async;

    /** @throws IllegalArgumentException when the target is not a usable path */
    TunnelRequest(HttpServletRequest outer, SealingResponse response, String method, String target, JsonNode h, byte[] body,
            boolean forward, String sessionHeader, boolean raw, boolean inheritHeaders) {
        super(outer);
        this.response = response;
        this.method = method;
        this.body = body;
        this.forward = forward;
        this.sessionHeaderLower = sessionHeader.toLowerCase(Locale.ROOT);

        int hash = target.indexOf('#');
        if (hash >= 0) target = target.substring(0, hash);
        int q = target.indexOf('?');
        String path = encode(q < 0 ? target : target.substring(0, q), PATH_CHARS);
        this.queryString = q < 0 ? null : encode(target.substring(q + 1), QUERY_CHARS);
        String decoded = decodePath(path);
        this.dispatchPath = queryString == null ? path : path + "?" + queryString;
        this.requestUri = outer.getContextPath() + path;
        // A servlet mapped to a path prefix ("/*") keeps its servlet path; otherwise the whole path is the servlet path.
        String outerServletPath = outer.getServletPath();
        if (outer.getPathInfo() != null && decoded.startsWith(outerServletPath + "/")) {
            this.servletPath = outerServletPath;
            this.pathInfo = decoded.substring(outerServletPath.length());
        } else {
            this.servletPath = decoded;
            this.pathInfo = null;
        }

        for (Enumeration<String> names = outer.getHeaderNames(); names != null && names.hasMoreElements();) {
            String name = names.nextElement();
            String lower = name.toLowerCase(Locale.ROOT);
            // Strict mode: nothing of the outer request reaches the application except its Host.
            if (!inheritHeaders && !lower.equals("host")) continue;
            if (!OUTER_ONLY.contains(lower) && !lower.equals(sessionHeaderLower)) headers.put(name, Collections.list(outer.getHeaders(name)));
        }
        for (Iterator<Map.Entry<String, JsonNode>> it = h.fields(); it.hasNext();) {
            Map.Entry<String, JsonNode> e = it.next();
            String lower = e.getKey().toLowerCase(Locale.ROOT);
            if (!HOP_HEADERS.contains(lower) && !lower.equals(sessionHeaderLower) && e.getValue().isValueNode() && !e.getValue().isNull()) {
                headers.remove(e.getKey());
                headers.put(e.getKey(), List.of(e.getValue().asText()));
            }
        }
        if (body != null) {
            headers.putIfAbsent("Content-Type", List.of(raw ? "application/octet-stream" : "application/json"));
            headers.remove("Content-Length");
            headers.put("Content-Length", List.of(Integer.toString(body.length)));
        }
    }

    /** Context-relative path and query for {@code getRequestDispatcher}. */
    String dispatchPath() { return dispatchPath; }

    // ---------------------------------------------------------------- method and path

    @Override
    public String getMethod() { return method; }

    private boolean container() { return forward && !frozen; }

    @Override
    public String getRequestURI() { return container() ? super.getRequestURI() : requestUri; }

    @Override
    public StringBuffer getRequestURL() {
        StringBuffer url = new StringBuffer(getScheme()).append("://").append(getServerName());
        int port = getServerPort();
        boolean standard = ("http".equals(getScheme()) && port == 80) || ("https".equals(getScheme()) && port == 443);
        if (port > 0 && !standard) url.append(':').append(port);
        return url.append(getRequestURI());
    }

    @Override
    public String getServletPath() { return container() ? super.getServletPath() : servletPath; }

    @Override
    public String getPathInfo() { return container() ? super.getPathInfo() : pathInfo; }

    @Override
    public String getPathTranslated() { return container() ? super.getPathTranslated() : null; }

    @Override
    public String getQueryString() { return container() ? super.getQueryString() : queryString; }

    @Override
    public HttpServletMapping getHttpServletMapping() {
        return forward && frozen && mapping != null ? mapping : super.getHttpServletMapping();
    }

    /**
     * After a forward returns, the container no longer answers path questions with the forwarded
     * values, but an asynchronous handler still needs them (the ASYNC dispatch goes to the request
     * URI). Keep what the container said when asynchronous processing started.
     */
    private void freeze() {
        if (!forward || frozen) return;
        requestUri = super.getRequestURI();
        servletPath = super.getServletPath();
        pathInfo = super.getPathInfo();
        queryString = super.getQueryString();
        mapping = super.getHttpServletMapping();
        frozen = true;
    }

    // ---------------------------------------------------------------- parameters

    private Map<String, String[]> parameters() {
        if (parameters == null) {
            Map<String, List<String>> all = new LinkedHashMap<>();
            String query = getQueryString();
            if (query != null) {
                for (String pair : query.split("&")) {
                    if (pair.isEmpty()) continue;
                    int eq = pair.indexOf('=');
                    try {
                        String name = formDecode(eq < 0 ? pair : pair.substring(0, eq));
                        String value = eq < 0 ? "" : formDecode(pair.substring(eq + 1));
                        all.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
                    } catch (IllegalArgumentException ignored) {
                        // a malformed pair is dropped, like containers do
                    }
                }
            }
            // Form fields of the body: a URL-encoded form, or the text fields of a multipart form.
            String type = getContentType() == null ? "" : getContentType().toLowerCase(Locale.ROOT);
            if (body != null && type.startsWith("application/x-www-form-urlencoded")) {
                for (String pair : new String(body, StandardCharsets.UTF_8).split("&")) {
                    if (pair.isEmpty()) continue;
                    int eq = pair.indexOf('=');
                    try {
                        all.computeIfAbsent(formDecode(eq < 0 ? pair : pair.substring(0, eq)), k -> new ArrayList<>())
                                .add(eq < 0 ? "" : formDecode(pair.substring(eq + 1)));
                    } catch (IllegalArgumentException ignored) {
                        // a malformed pair is dropped, like containers do
                    }
                }
            } else if (type.startsWith("multipart/form-data")) {
                try {
                    for (jakarta.servlet.http.Part part : multipart()) {
                        if (part.getSubmittedFileName() == null) {
                            all.computeIfAbsent(part.getName(), k -> new ArrayList<>()).add(((Multipart.BytesPart) part).text());
                        }
                    }
                } catch (IOException ignored) {
                    // not a readable form: no fields, and getParts() reports the error
                }
            }
            Map<String, String[]> out = new LinkedHashMap<>();
            all.forEach((k, v) -> out.put(k, v.toArray(String[]::new)));
            parameters = Collections.unmodifiableMap(out);
        }
        return parameters;
    }

    private List<jakarta.servlet.http.Part> parts;

    /** The parts of a multipart form that came through the tunnel, parsed on first use. */
    private List<jakarta.servlet.http.Part> multipart() throws IOException {
        if (parts == null) parts = Multipart.parse(body == null ? new byte[0] : body, Multipart.boundary(getContentType()));
        return parts;
    }

    @Override
    public java.util.Collection<jakarta.servlet.http.Part> getParts() throws IOException, jakarta.servlet.ServletException {
        String type = getContentType();
        if (type == null || !type.toLowerCase(Locale.ROOT).startsWith("multipart/form-data")) {
            throw new jakarta.servlet.ServletException("the request is not multipart/form-data");
        }
        return multipart();
    }

    @Override
    public jakarta.servlet.http.Part getPart(String name) throws IOException, jakarta.servlet.ServletException {
        for (jakarta.servlet.http.Part part : getParts()) if (part.getName().equals(name)) return part;
        return null;
    }

    @Override
    public String getParameter(String name) {
        String[] values = parameters().get(name);
        return values == null || values.length == 0 ? null : values[0];
    }

    @Override
    public Map<String, String[]> getParameterMap() { return parameters(); }

    @Override
    public Enumeration<String> getParameterNames() { return Collections.enumeration(parameters().keySet()); }

    @Override
    public String[] getParameterValues(String name) { return parameters().get(name); }

    // ---------------------------------------------------------------- headers

    @Override
    public String getHeader(String name) {
        List<String> values = headers.get(name);
        return values == null || values.isEmpty() ? null : values.get(0);
    }

    @Override
    public Enumeration<String> getHeaders(String name) {
        List<String> values = headers.get(name);
        return Collections.enumeration(values == null ? List.<String>of() : values);
    }

    @Override
    public Enumeration<String> getHeaderNames() { return Collections.enumeration(headers.keySet()); }

    @Override
    public int getIntHeader(String name) {
        String value = getHeader(name);
        return value == null ? -1 : Integer.parseInt(value.trim());
    }

    @Override
    public long getDateHeader(String name) {
        String value = getHeader(name);
        if (value == null) return -1L;
        try {
            return ZonedDateTime.parse(value.trim(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli();
        } catch (DateTimeParseException e) {
            throw new IllegalArgumentException("not a date: " + value, e);
        }
    }

    @Override
    public String getContentType() { return getHeader("Content-Type"); }

    @Override
    public int getContentLength() { return body == null ? -1 : body.length; }

    @Override
    public long getContentLengthLong() { return body == null ? -1L : body.length; }

    @Override
    public String getCharacterEncoding() {
        if (characterEncoding != null) return characterEncoding;
        String declared = charsetOf(getContentType());
        return declared != null ? declared : body != null ? "UTF-8" : null;
    }

    @Override
    public void setCharacterEncoding(String encoding) { characterEncoding = encoding; }

    // ---------------------------------------------------------------- body

    @Override
    public ServletInputStream getInputStream() {
        if (reader != null) throw new IllegalStateException("getReader() has already been called for this request");
        if (stream == null) stream = new BodyStream(body == null ? new byte[0] : body);
        return stream;
    }

    @Override
    public BufferedReader getReader() {
        if (stream != null) throw new IllegalStateException("getInputStream() has already been called for this request");
        if (reader == null) {
            Charset charset = StandardCharsets.UTF_8;
            try {
                String name = getCharacterEncoding();
                if (name != null) charset = Charset.forName(name);
            } catch (IllegalArgumentException ignored) {
                // unknown charset: the body is UTF-8 JSON
            }
            reader = new BufferedReader(new InputStreamReader(new ByteArrayInputStream(body == null ? new byte[0] : body), charset));
        }
        return reader;
    }

    private static final class BodyStream extends ServletInputStream {
        private final ByteArrayInputStream in;

        BodyStream(byte[] body) { this.in = new ByteArrayInputStream(body); }

        @Override
        public int read() { return in.read(); }

        @Override
        public int read(byte[] b, int off, int len) { return in.read(b, off, len); }

        @Override
        public int available() { return in.available(); }

        @Override
        public boolean isFinished() { return in.available() == 0; }

        @Override
        public boolean isReady() { return true; }

        @Override
        public void setReadListener(ReadListener listener) {
            try {
                if (!isFinished()) listener.onDataAvailable();
                if (isFinished()) listener.onAllDataRead();
            } catch (IOException e) {
                listener.onError(e);
            }
        }
    }

    // ---------------------------------------------------------------- async

    /** Always hands the wrappers to the container, so an asynchronous handler writes into the sealing response. */
    @Override
    public AsyncContext startAsync() { return startAsync(this, response); }

    @Override
    public AsyncContext startAsync(ServletRequest servletRequest, ServletResponse servletResponse) {
        freeze();
        async = response.track(super.startAsync(servletRequest, servletResponse));
        return async;
    }

    @Override
    public AsyncContext getAsyncContext() {
        AsyncContext current = super.getAsyncContext();   // throws IllegalStateException when not in async mode
        return async != null ? async : current;
    }

    // ---------------------------------------------------------------- encoding helpers

    /** Percent-encode what may not appear raw in a URI (spaces, non-ASCII…); existing escapes are kept. */
    private static String encode(String raw, String allowed) {
        StringBuilder out = null;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || allowed.indexOf(c) >= 0;
            if (ok && out == null) continue;
            if (out == null) out = new StringBuilder(raw.length() + 16).append(raw, 0, i);
            if (ok) {
                out.append(c);
                continue;
            }
            int cp = raw.codePointAt(i);
            if (Character.isSupplementaryCodePoint(cp)) i++;
            for (byte b : new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8)) {
                out.append('%').append(Character.toUpperCase(Character.forDigit((b >> 4) & 0xF, 16)))
                        .append(Character.toUpperCase(Character.forDigit(b & 0xF, 16)));
            }
        }
        return out == null ? raw : out.toString();
    }

    /**
     * Decode a path the way a container does (path parameters removed) and refuse what a container
     * would normalise away or reject: dot segments, backslashes, control characters, bad escapes.
     */
    private static String decodePath(String path) {
        StringBuilder out = new StringBuilder(path.length());
        String[] segments = path.split("/", -1);          // the path starts with "/", so segments[0] is empty
        for (int i = 1; i < segments.length; i++) {
            String segment = segments[i];
            int semi = segment.indexOf(';');
            if (semi >= 0) segment = segment.substring(0, semi);
            segment = percentDecode(segment, false);
            if (segment.equals(".") || segment.equals("..")) throw new IllegalArgumentException("dot segment");
            for (int j = 0; j < segment.length(); j++) {
                char c = segment.charAt(j);
                if (c < 0x20 || c == 0x7F || c == '\\' || c == '/') throw new IllegalArgumentException("illegal character in path");
            }
            out.append('/').append(segment);
        }
        return out.toString();
    }

    private static String formDecode(String s) { return percentDecode(s, true); }

    private static String percentDecode(String s, boolean plusIsSpace) {
        if (s.indexOf('%') < 0 && (!plusIsSpace || s.indexOf('+') < 0)) return s;
        ByteArrayOutputStream out = new ByteArrayOutputStream(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '%') {
                if (i + 2 >= s.length()) throw new IllegalArgumentException("bad escape");
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi < 0 || lo < 0) throw new IllegalArgumentException("bad escape");
                out.write((hi << 4) | lo);
                i += 2;
            } else if (c == '+' && plusIsSpace) {
                out.write(' ');
            } else {
                out.writeBytes(String.valueOf(c).getBytes(StandardCharsets.UTF_8));
            }
        }
        return out.toString(StandardCharsets.UTF_8);
    }

    /** The charset parameter of a Content-Type value, or {@code null}. */
    static String charsetOf(String contentType) {
        if (contentType == null) return null;
        for (String part : contentType.split(";")) {
            String p = part.trim();
            if (p.regionMatches(true, 0, "charset=", 0, 8)) {
                String v = p.substring(8).trim();
                if (v.length() > 1 && v.startsWith("\"") && v.endsWith("\"")) v = v.substring(1, v.length() - 1);
                return v.isEmpty() ? null : v;
            }
        }
        return null;
    }
}
