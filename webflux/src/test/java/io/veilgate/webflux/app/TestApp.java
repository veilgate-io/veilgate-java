package io.veilgate.webflux.app;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;

import reactor.core.publisher.Mono;

/** The reactive application behind the tunnel: one WebFlux controller that echoes the restored request. */
@SpringBootApplication
public class TestApp {

    /** Header names the echo endpoint reflects back (lower-cased), covering both the default and the custom session header. */
    private static final List<String> REPORTED = List.of("Authorization", "X-Custom", "Content-Type", "Content-Length",
            "X-PQ-Session", "X-Sess", "Accept-Encoding");

    /** The application's own WebSocket endpoint: echoes, reports what it was opened with, and closes on "bye". */
    @org.springframework.context.annotation.Bean
    org.springframework.web.reactive.HandlerMapping chatMapping() {
        org.springframework.web.reactive.socket.WebSocketHandler chat = new org.springframework.web.reactive.socket.WebSocketHandler() {
            @Override
            public List<String> getSubProtocols() { return List.of("v2", "v1"); }

            @Override
            public Mono<Void> handle(org.springframework.web.reactive.socket.WebSocketSession session) {
                org.springframework.web.reactive.socket.HandshakeInfo info = session.getHandshakeInfo();
                String welcome = "welcome " + info.getHeaders().getFirst("Authorization") + " " + info.getUri().getQuery() + " " + info.getSubProtocol();
                reactor.core.publisher.Sinks.Many<org.springframework.web.reactive.socket.WebSocketMessage> out =
                        reactor.core.publisher.Sinks.many().unicast().onBackpressureBuffer();
                out.tryEmitNext(session.textMessage(welcome));
                Mono<Void> in = session.receive().doOnNext(m -> {
                    if (m.getType() == org.springframework.web.reactive.socket.WebSocketMessage.Type.TEXT) {
                        String text = m.getPayloadAsText();
                        if (text.equals("bye")) out.tryEmitComplete(); else out.tryEmitNext(session.textMessage("echo:" + text));
                    } else {
                        out.tryEmitNext(m.retain());
                    }
                }).then();
                Mono<Void> send = session.send(out.asFlux())
                        .then(Mono.defer(() -> session.close(new org.springframework.web.reactive.socket.CloseStatus(4001, "done"))));
                return Mono.when(in, send);
            }
        };
        return new org.springframework.web.reactive.handler.SimpleUrlHandlerMapping(Map.of("/secret/chat", chat), -1);
    }

    @RestController
    static class Api {

        @RequestMapping("/echo")
        Mono<Map<String, Object>> echo(ServerWebExchange exchange, @RequestBody(required = false) String body) {
            ServerHttpRequest request = exchange.getRequest();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("method", request.getMethod().name());
            out.put("uri", request.getPath().value());
            out.put("query", request.getURI().getRawQuery());
            Map<String, String> headers = new TreeMap<>();
            for (String name : REPORTED) {
                String value = request.getHeaders().getFirst(name);
                if (value != null) headers.put(name.toLowerCase(), value);
            }
            out.put("headers", headers);
            out.put("body", body);
            return Mono.just(out);
        }

        @org.springframework.web.bind.annotation.GetMapping("/login")
        Mono<org.springframework.http.ResponseEntity<Map<String, Object>>> login(ServerWebExchange exchange) {
            exchange.getResponse().addCookie(org.springframework.http.ResponseCookie.from("sid", "cookie-secret-123").httpOnly(true).path("/").build());
            return Mono.just(org.springframework.http.ResponseEntity.status(201).header("X-Request-Id", "req-7f3a")
                    .header("Location", "/account/42").header("X-Multi", "a").header("X-Multi", "b").body(Map.of("ok", true)));
        }

        /** A download: bytes that are not text. */
        @org.springframework.web.bind.annotation.GetMapping(value = "/file", produces = "image/png")
        Mono<byte[]> file() { return Mono.just(FILE); }

        /** A multipart upload, read the way an application reads one. */
        @org.springframework.web.bind.annotation.PostMapping("/upload")
        Mono<Map<String, Object>> upload(@org.springframework.web.bind.annotation.RequestPart("title") org.springframework.http.codec.multipart.FormFieldPart title,
                @org.springframework.web.bind.annotation.RequestPart("file") org.springframework.http.codec.multipart.FilePart file) {
            return org.springframework.core.io.buffer.DataBufferUtils.join(file.content()).map(buf -> {
                byte[] bytes = new byte[buf.readableByteCount()];
                buf.read(bytes);
                org.springframework.core.io.buffer.DataBufferUtils.release(buf);
                return Map.<String, Object>of("title", title.value(), "name", file.filename(), "sha", sha(bytes));
            });
        }

        /** A raw upload. */
        @org.springframework.web.bind.annotation.PostMapping("/blob")
        Mono<Map<String, Object>> blob(@RequestBody byte[] body,
                @org.springframework.web.bind.annotation.RequestHeader("Content-Type") String type) {
            return Mono.just(Map.of("type", type, "sha", sha(body)));
        }

        @org.springframework.web.bind.annotation.GetMapping("/rows/all")
        Mono<Map<String, Object>> rows() {
            return Mono.just(Map.of("rows", java.util.Collections.nCopies(400, "the same words again and again")));
        }

        @org.springframework.web.bind.annotation.GetMapping("/size")
        Mono<Map<String, Object>> size(@org.springframework.web.bind.annotation.RequestParam int n) {
            return Mono.just(Map.of("data", "x".repeat(n)));
        }
    }

    public static final byte[] FILE = fileBytes();

    private static byte[] fileBytes() {
        byte[] bytes = new byte[5000];
        new java.util.Random(7).nextBytes(bytes);
        byte[] head = { (byte) 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, (byte) 0xff, (byte) 0xd8, 0x00, (byte) 0x80 };
        System.arraycopy(head, 0, bytes, 0, head.length);
        return bytes;
    }

    public static String sha(byte[] bytes) {
        try {
            return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
