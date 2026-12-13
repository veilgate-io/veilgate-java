package io.veilgate.servlet;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

import jakarta.servlet.http.Part;

/**
 * The parts of a {@code multipart/form-data} body that arrived through the tunnel. The container
 * parses the outer request, which is a record; the form inside it is parsed here, so that
 * {@code getParts()}, and with it Spring's {@code MultipartFile}, work as for a plain upload.
 */
final class Multipart {
    private Multipart() {}

    /** The {@code boundary} parameter of a Content-Type, or {@code null}. */
    static String boundary(String contentType) {
        if (contentType == null) return null;
        for (String param : contentType.split(";")) {
            String p = param.trim();
            if (p.regionMatches(true, 0, "boundary=", 0, 9)) {
                String value = p.substring(9).trim();
                if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) value = value.substring(1, value.length() - 1);
                return value.isEmpty() ? null : value;
            }
        }
        return null;
    }

    /** @throws IOException when the body is not the multipart text its boundary announces */
    static List<Part> parse(byte[] body, String boundary) throws IOException {
        if (boundary == null) throw new IOException("multipart request without a boundary");
        byte[] delimiter = ("--" + boundary).getBytes(StandardCharsets.ISO_8859_1);
        List<Part> parts = new ArrayList<>();
        int at = indexOf(body, delimiter, 0);
        if (at < 0) throw new IOException("multipart boundary not found");
        while (true) {
            int pos = at + delimiter.length;
            if (pos + 1 < body.length && body[pos] == '-' && body[pos + 1] == '-') break;        // the closing delimiter
            while (pos < body.length && (body[pos] == ' ' || body[pos] == '\t')) pos++;
            if (pos + 1 >= body.length || body[pos] != '\r' || body[pos + 1] != '\n') throw new IOException("malformed multipart delimiter");
            pos += 2;
            Map<String, List<String>> headers = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            while (true) {
                int eol = indexOf(body, CRLF, pos);
                if (eol < 0) throw new IOException("malformed multipart headers");
                if (eol == pos) { pos += 2; break; }
                String line = new String(body, pos, eol - pos, StandardCharsets.UTF_8);
                int colon = line.indexOf(':');
                if (colon > 0) headers.computeIfAbsent(line.substring(0, colon).trim(), k -> new ArrayList<>()).add(line.substring(colon + 1).trim());
                pos = eol + 2;
            }
            int next = indexOf(body, delimiter, pos);
            if (next < 0) throw new IOException("multipart body is not closed");
            int end = next >= pos + 2 && body[next - 2] == '\r' && body[next - 1] == '\n' ? next - 2 : next;
            List<String> disposition = headers.get("Content-Disposition");
            String name = disposition == null ? null : parameter(disposition.get(0), "name");
            if (name != null) parts.add(new BytesPart(name, parameter(disposition.get(0), "filename"), headers, body, pos, end - pos));
            at = next;
        }
        return parts;
    }

    private static final byte[] CRLF = { '\r', '\n' };

    private static int indexOf(byte[] data, byte[] pattern, int from) {
        outer:
        for (int i = Math.max(from, 0); i <= data.length - pattern.length; i++) {
            for (int j = 0; j < pattern.length; j++) if (data[i + j] != pattern[j]) continue outer;
            return i;
        }
        return -1;
    }

    /** A parameter of a header value such as {@code form-data; name="file"; filename="a.png"}. */
    static String parameter(String header, String wanted) {
        String star = null, plain = null;
        int i = header.indexOf(';');
        while (i >= 0 && i < header.length()) {
            int eq = header.indexOf('=', i);
            if (eq < 0) break;
            String key = header.substring(i + 1, eq).trim().toLowerCase(Locale.ROOT);
            int pos = eq + 1;
            StringBuilder value = new StringBuilder();
            if (pos < header.length() && header.charAt(pos) == '"') {
                for (pos++; pos < header.length() && header.charAt(pos) != '"'; pos++) {
                    char c = header.charAt(pos);
                    // Browsers escape only the quote; a backslash before anything else is part of the name (Windows paths).
                    if (c == '\\' && pos + 1 < header.length() && header.charAt(pos + 1) == '"') c = header.charAt(++pos);
                    value.append(c);
                }
                pos++;
            } else {
                while (pos < header.length() && header.charAt(pos) != ';') value.append(header.charAt(pos++));
            }
            if (key.equals(wanted)) plain = value.toString().trim();
            if (key.equals(wanted + "*")) star = extended(value.toString().trim());
            i = header.indexOf(';', pos);
        }
        return star != null ? star : plain;
    }

    /** RFC 5987 {@code UTF-8''percent-encoded}. */
    private static String extended(String value) {
        int quote = value.indexOf("''");
        if (quote < 0) return null;
        try {
            return URLDecoder.decode(value.substring(quote + 2).replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** One part, backed by the request body. */
    static final class BytesPart implements Part {
        private final String name;
        private final String fileName;
        private final Map<String, List<String>> headers;
        private final byte[] data;
        private final int offset;
        private final int length;

        BytesPart(String name, String fileName, Map<String, List<String>> headers, byte[] data, int offset, int length) {
            this.name = name;
            this.fileName = fileName;
            this.headers = headers;
            this.data = data;
            this.offset = offset;
            this.length = length;
        }

        /** The content as text, for a form field. */
        String text() {
            String charset = TunnelRequest.charsetOf(getContentType());
            try {
                return new String(data, offset, length, charset == null ? StandardCharsets.UTF_8 : java.nio.charset.Charset.forName(charset));
            } catch (IllegalArgumentException e) {
                return new String(data, offset, length, StandardCharsets.UTF_8);
            }
        }

        @Override public InputStream getInputStream() { return new ByteArrayInputStream(data, offset, length); }
        @Override public String getContentType() { return getHeader("Content-Type"); }
        @Override public String getName() { return name; }
        @Override public String getSubmittedFileName() { return fileName; }
        @Override public long getSize() { return length; }
        @Override public void write(String file) throws IOException {
            try (InputStream in = getInputStream()) { Files.copy(in, Path.of(file), java.nio.file.StandardCopyOption.REPLACE_EXISTING); }
        }
        @Override public void delete() {}
        @Override public String getHeader(String header) {
            List<String> values = headers.get(header);
            return values == null || values.isEmpty() ? null : values.get(0);
        }
        @Override public Collection<String> getHeaders(String header) {
            List<String> values = headers.get(header);
            return values == null ? List.of() : List.copyOf(values);
        }
        @Override public Collection<String> getHeaderNames() { return List.copyOf(headers.keySet()); }
    }
}
