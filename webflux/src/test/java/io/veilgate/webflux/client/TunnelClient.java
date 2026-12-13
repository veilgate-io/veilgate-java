package io.veilgate.webflux.client;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import io.veilgate.crypto.Envelope;
import io.veilgate.crypto.KeySchedule;
import io.veilgate.crypto.Records;
import io.veilgate.crypto.Suite;

/** A minimal Veilgate client for tests: handshake, sealed calls, and access to the raw exchange. */
public class TunnelClient {
    private static final ObjectMapper JSON = new ObjectMapper();

    private final HttpClient http = HttpClient.newHttpClient();
    private final String base;       // e.g. http://localhost:54321
    private final String basePath;   // e.g. /pq
    private final String token;

    // Handshake naming. Defaults match the server defaults; a test with a non-default profile
    // overrides them with naming(...) / fields(...) so client and server still agree.
    private String openSegment = "/open";
    private String callSegment = "/call";
    /** Empty: the session id travels as the first 16 bytes of the call body. */
    private String sessionHeader = "";
    private String fV = "v";
    private String fSuites = "suites";
    private String fPk = "pk";
    private String fSuite = "suite";
    private String fSid = "sid";
    private String fCt = "ct";

    private String sid;
    private byte[] c2s;
    private byte[] s2c;
    private long counter;

    /** The inner answer of one tunnelled call. */
    public record Result(int status, JsonNode body, HttpResponse<byte[]> outer, byte[] raw) {}

    public TunnelClient(String base, String token) { this(base, "/pq", token); }

    public TunnelClient(String base, String basePath, String token) {
        this.base = base;
        this.basePath = basePath;
        this.token = token;
    }

    /** Point the client at non-default open/call path segments and session header. */
    public TunnelClient naming(String openSegment, String callSegment, String sessionHeader) {
        this.openSegment = openSegment;
        this.callSegment = callSegment;
        this.sessionHeader = sessionHeader;
        return this;
    }

    /** Use non-default handshake JSON field names (request, response and 426 body). */
    public TunnelClient fields(String v, String suites, String pk, String suite, String sid, String ct) {
        this.fV = v;
        this.fSuites = suites;
        this.fPk = pk;
        this.fSuite = suite;
        this.fSid = sid;
        this.fCt = ct;
        return this;
    }

    public String sid() { return sid; }
    /** The session's channel secret, for WebSocket tests. */
    public byte[] chan() { return chan; }
    private byte[] chan;
    /** The {@code h} member of the last response record: the application's response headers. */
    public JsonNode lastHeaders() { return lastHeaders; }
    private JsonNode lastHeaders;
    public String openSegment() { return openSegment; }
    public String callSegment() { return callSegment; }

    // ---------------------------------------------------------------- handshake

    /**
     * POST {base}{open} offering {@code suites} with the public key of {@code kem}, sealed in the
     * handshake envelope. A sealed answer (200, 426) is returned opened: its body is the JSON inside.
     */
    public HttpResponse<byte[]> hello(TestKem kem, List<String> suites) throws IOException, InterruptedException {
        ObjectNode req = JSON.createObjectNode();
        req.put(fV, 2);
        suites.forEach(req.putArray(fSuites)::add);
        req.put(fPk, Base64.getEncoder().encodeToString(kem.publicKey()));
        Envelope.Keys keys = Envelope.keys(token);
        byte[] sealed = Envelope.seal(keys.c2s(), Envelope.requestAad(), JSON.writeValueAsBytes(req));
        lastOpenRequest = sealed;
        HttpResponse<byte[]> res = post(openSegment, sealed, Map.of("Content-Type", "application/octet-stream"));
        lastOpenResponse = res.body();
        if (res.statusCode() != 200 && res.statusCode() != 426) return res;
        byte[] opened;
        try {
            opened = Envelope.open(keys.s2c(), Envelope.responseAad(sealed), res.body());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the handshake answer did not open", e);
        }
        return new Opened(res, opened);
    }

    /** POST {base}{open} with {@code json} sealed in the handshake envelope; the answer as it came. */
    public HttpResponse<byte[]> openWith(String json) throws IOException, InterruptedException {
        byte[] sealed = Envelope.seal(Envelope.keys(token).c2s(), Envelope.requestAad(), json.getBytes(StandardCharsets.UTF_8));
        return post(openSegment, sealed, Map.of("Content-Type", "application/octet-stream"));
    }

    /** The bytes of the last handshake as they crossed the wire. */
    public byte[] lastOpenRequest() { return lastOpenRequest; }
    public byte[] lastOpenResponse() { return lastOpenResponse; }
    private byte[] lastOpenRequest;
    private byte[] lastOpenResponse;

    /** A handshake answer with the envelope removed. */
    private record Opened(HttpResponse<byte[]> outer, byte[] body) implements HttpResponse<byte[]> {
        @Override public int statusCode() { return outer.statusCode(); }
        @Override public HttpRequest request() { return outer.request(); }
        @Override public java.util.Optional<HttpResponse<byte[]>> previousResponse() { return outer.previousResponse(); }
        @Override public java.net.http.HttpHeaders headers() { return outer.headers(); }
        @Override public java.util.Optional<javax.net.ssl.SSLSession> sslSession() { return outer.sslSession(); }
        @Override public URI uri() { return outer.uri(); }
        @Override public HttpClient.Version version() { return outer.version(); }
    }

    public TunnelClient handshake() throws IOException, InterruptedException { return handshake(Suite.HYBRID_768); }

    /** Handshake with one suite and derive the session keys; fails unless the server answers 200. */
    public TunnelClient handshake(Suite suite) throws IOException, InterruptedException {
        TestKem kem = new TestKem(suite);
        HttpResponse<byte[]> res = hello(kem, List.of(suite.id()));
        if (res.statusCode() != 200) {
            throw new IllegalStateException("hello answered " + res.statusCode() + " " + new String(res.body(), StandardCharsets.UTF_8));
        }
        JsonNode json = JSON.readTree(res.body());
        if (!suite.id().equals(json.path(fSuite).asText())) throw new IllegalStateException("server chose " + json.path(fSuite));
        byte[] ct = Base64.getDecoder().decode(json.path(fCt).asText());
        KeySchedule.Keys keys = KeySchedule.derive(suite, kem.decapsulate(ct), token, kem.publicKey(), ct);
        this.sid = json.path(fSid).asText();
        this.c2s = keys.c2s();
        this.s2c = keys.s2c();
        this.chan = keys.chan();
        this.counter = 0;
        return this;
    }

    // ---------------------------------------------------------------- calls

    public Result call(String method, String path) throws IOException, InterruptedException {
        return call(method, path, null, Map.of());
    }

    /** One tunnelled call. Fails unless the outer answer is a sealed record that opens. */
    public Result call(String method, String path, Object body, Map<String, String> headers) throws IOException, InterruptedException {
        long requestCounter = counter + 1;
        HttpResponse<byte[]> outer = send(seal(method, path, body, headers));
        if (outer.statusCode() != 200) {
            throw new IllegalStateException("call answered " + outer.statusCode() + " " + new String(outer.body(), StandardCharsets.UTF_8));
        }
        try {
            byte[] plain = Records.inflate(Records.open(s2c, Records.responseAad(requestCounter), outer.body()));
            Records.Message message = Records.message(plain);
            JsonNode json = JSON.readTree(message.head());
            lastHeaders = json.path("h");
            return new Result(json.path("s").asInt(), json.get("b"), outer, message.body());
        } catch (GeneralSecurityException | java.util.zip.DataFormatException e) {
            throw new IllegalStateException("the response record did not open", e);
        }
    }

    /** Seal {m,p,b,h} with the next request counter. */
    public byte[] seal(String method, String path, Object body, Map<String, String> headers) throws IOException {
        ObjectNode msg = JSON.createObjectNode();
        msg.put("m", method).put("p", path);
        if (body != null) msg.set("b", JSON.valueToTree(body));
        if (headers != null && !headers.isEmpty()) msg.set("h", JSON.valueToTree(headers));
        if (acceptCompressed) msg.put("z", 1);
        return Records.seal(c2s, ++counter, Records.requestAad(), JSON.writeValueAsBytes(msg));
    }

    /** Announce that this client reads compressed responses. */
    public TunnelClient acceptCompressed() { this.acceptCompressed = true; return this; }
    private boolean acceptCompressed;

    /** One tunnelled call whose body is raw bytes (a file, a multipart form). */
    public Result upload(String method, String path, byte[] bytes, Map<String, String> headers) throws IOException, InterruptedException {
        ObjectNode msg = JSON.createObjectNode();
        msg.put("m", method).put("p", path);
        if (headers != null && !headers.isEmpty()) msg.set("h", JSON.valueToTree(headers));
        long requestCounter = ++counter;
        HttpResponse<byte[]> outer = send(Records.seal(c2s, requestCounter, Records.requestAad(), Records.frame(JSON.writeValueAsBytes(msg), bytes)));
        if (outer.statusCode() != 200) throw new IllegalStateException("upload answered " + outer.statusCode());
        try {
            Records.Message message = Records.message(Records.open(s2c, Records.responseAad(requestCounter), outer.body()));
            JsonNode json = JSON.readTree(message.head());
            return new Result(json.path("s").asInt(), json.get("b"), outer, message.body());
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the response record did not open", e);
        }
    }

    /** POST {base}{call} with this session's id and the given record bytes; no interpretation. */
    public HttpResponse<byte[]> send(byte[] record) throws IOException, InterruptedException {
        if (!sessionHeader.isEmpty()) return post(callSegment, record, Map.of("Content-Type", "application/octet-stream", sessionHeader, sid));
        byte[] id = Base64.getUrlDecoder().decode(sid);
        byte[] body = new byte[id.length + record.length];
        System.arraycopy(id, 0, body, 0, id.length);
        System.arraycopy(record, 0, body, id.length, record.length);
        return post(callSegment, body, Map.of("Content-Type", "application/octet-stream"));
    }

    public HttpResponse<byte[]> post(String endpoint, byte[] body, Map<String, String> headers) throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + basePath + endpoint))
                .POST(HttpRequest.BodyPublishers.ofByteArray(body));
        headers.forEach(b::header);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    /** A plain (not tunnelled) request. */
    public HttpResponse<String> plain(String method, String path, Map<String, String> headers) throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(base + path)).method(method, HttpRequest.BodyPublishers.noBody());
        headers.forEach(b::header);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    public static String error(HttpResponse<byte[]> response) throws IOException {
        return response.body().length == 0 ? null : JSON.readTree(response.body()).path("error").asText(null);
    }
}
