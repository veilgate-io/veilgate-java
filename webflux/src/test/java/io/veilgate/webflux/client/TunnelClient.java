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

    // Plaintext handshake naming. Defaults match the veilgate 0.2.0 server defaults; a test with a
    // non-default profile overrides them with naming(...) / fields(...) so client and server still agree.
    private String openSegment = "/open";
    private String callSegment = "/call";
    private String sessionHeader = "X-PQ-Session";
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
    public record Result(int status, JsonNode body, HttpResponse<byte[]> outer) {}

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

    /** POST {base}{open} offering {@code suites} with the public key of {@code kem}; no interpretation. */
    public HttpResponse<byte[]> hello(TestKem kem, List<String> suites) throws IOException, InterruptedException {
        ObjectNode req = JSON.createObjectNode();
        req.put(fV, 1);
        suites.forEach(req.putArray(fSuites)::add);
        req.put(fPk, Base64.getEncoder().encodeToString(kem.publicKey()));
        return post(openSegment, JSON.writeValueAsBytes(req), Map.of("Content-Type", "application/json"));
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
            byte[] plain = Records.open(s2c, Records.responseAad(requestCounter), outer.body());
            JsonNode json = JSON.readTree(plain);
            lastHeaders = json.path("h");
            return new Result(json.path("s").asInt(), json.get("b"), outer);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("the response record did not open", e);
        }
    }

    /** Seal {m,p,b,h} with the next request counter. */
    public byte[] seal(String method, String path, Object body, Map<String, String> headers) throws IOException {
        ObjectNode msg = JSON.createObjectNode();
        msg.put("m", method).put("p", path);
        if (body != null) msg.set("b", JSON.valueToTree(body));
        if (headers != null && !headers.isEmpty()) msg.set("h", JSON.valueToTree(headers));
        return Records.seal(c2s, ++counter, Records.requestAad(), JSON.writeValueAsBytes(msg));
    }

    /** POST {base}{call} with this session's id and the given record bytes; no interpretation. */
    public HttpResponse<byte[]> send(byte[] record) throws IOException, InterruptedException {
        return post(callSegment, record, Map.of("Content-Type", "application/octet-stream", sessionHeader, sid));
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
        return JSON.readTree(response.body()).path("error").asText(null);
    }
}
