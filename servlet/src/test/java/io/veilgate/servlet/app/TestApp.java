package io.veilgate.servlet.app;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.ServletRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.async.DeferredResult;

import jakarta.servlet.AsyncContext;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/** The application behind the tunnel: one Spring MVC controller and one plain servlet mapped to /raw/*. */
@SpringBootApplication
public class TestApp {

    @RestController
    static class Api {

        @RequestMapping("/echo")
        Map<String, Object> echo(HttpServletRequest request, @RequestBody(required = false) String body) {
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("method", request.getMethod());
            out.put("uri", request.getRequestURI());
            out.put("query", request.getQueryString());
            Map<String, List<String>> params = new TreeMap<>();
            request.getParameterMap().forEach((k, v) -> params.put(k, List.of(v)));
            out.put("params", params);
            Map<String, String> headers = new TreeMap<>();
            for (String name : List.of("Authorization", "X-Custom", "Content-Type", "Content-Length", "X-PQ-Session",
                    "Accept-Encoding", "X-Outer")) {
                if (request.getHeader(name) != null) headers.put(name.toLowerCase(), request.getHeader(name));
            }
            out.put("headers", headers);
            out.put("body", body);
            out.put("dispatcher", request.getDispatcherType().name());
            return out;
        }

        @GetMapping(value = "/text", produces = MediaType.TEXT_PLAIN_VALUE)
        String text() { return "hello wörld"; }

        @GetMapping(value = "/apples", produces = MediaType.TEXT_PLAIN_VALUE)
        String apples() { return "12 apples"; }

        @DeleteMapping("/nothing")
        ResponseEntity<Void> nothing() { return ResponseEntity.noContent().build(); }

        @PostMapping("/teapot")
        ResponseEntity<Map<String, Object>> teapot(@RequestBody Map<String, Object> body) {
            return ResponseEntity.status(418).header("ETag", "\"abc\"").body(Map.of("got", body));
        }

        @GetMapping("/async/callable")
        Callable<Map<String, Object>> callable(@RequestParam(defaultValue = "x") String name) {
            return () -> {
                Thread.sleep(50);
                return Map.of("async", "callable", "name", name);
            };
        }

        @GetMapping("/async/deferred")
        DeferredResult<Map<String, Object>> deferred() {
            DeferredResult<Map<String, Object>> result = new DeferredResult<>();
            CompletableFuture.delayedExecutor(50, TimeUnit.MILLISECONDS).execute(() -> result.setResult(Map.of("async", "deferred")));
            return result;
        }

        @GetMapping("/login")
        ResponseEntity<Map<String, Object>> login(HttpServletResponse response) {
            jakarta.servlet.http.Cookie cookie = new jakarta.servlet.http.Cookie("sid", "cookie-secret-123");
            cookie.setHttpOnly(true);
            cookie.setPath("/");
            response.addCookie(cookie);
            return ResponseEntity.status(201).header("X-Request-Id", "req-7f3a").header("Location", "/account/42")
                    .header("X-Multi", "a").header("X-Multi", "b").body(Map.of("ok", true));
        }

        @GetMapping("/size")
        Map<String, Object> size(@RequestParam int n) { return Map.of("data", "x".repeat(n)); }

        @GetMapping("/boom")
        String boom() { throw new IllegalStateException("boom"); }

        @GetMapping("/secret/data")
        Map<String, Object> secret() { return Map.of("secret", 42); }

        /** A download: bytes that are not text. */
        @GetMapping(value = "/file", produces = "image/png")
        org.springframework.http.ResponseEntity<byte[]> file() {
            return org.springframework.http.ResponseEntity.ok().header("Content-Disposition", "attachment; filename=\"a.png\"").body(FILE);
        }

        /** A multipart upload, read the way an application reads one. */
        @PostMapping("/upload")
        Map<String, Object> upload(@RequestParam("title") String title,
                @RequestParam("file") org.springframework.web.multipart.MultipartFile file) throws java.io.IOException {
            return Map.of("title", title, "name", String.valueOf(file.getOriginalFilename()), "type", String.valueOf(file.getContentType()),
                    "size", file.getSize(), "sha", sha(file.getBytes()));
        }

        /** A raw upload. */
        @PostMapping("/blob")
        Map<String, Object> blob(@org.springframework.web.bind.annotation.RequestBody byte[] body,
                @org.springframework.web.bind.annotation.RequestHeader("Content-Type") String type) {
            return Map.of("type", type, "size", body.length, "sha", sha(body));
        }

        @GetMapping("/rows/all")
        Map<String, Object> rows() { return Map.of("rows", java.util.Collections.nCopies(400, "the same words again and again")); }

        @GetMapping("/seen")
        Map<String, Object> seen(jakarta.servlet.http.HttpServletRequest request) {
            Map<String, Object> out = new java.util.TreeMap<>();
            for (String name : java.util.Collections.list(request.getHeaderNames())) out.put(name.toLowerCase(), request.getHeader(name));
            return out;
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

    /** The application's own WebSocket endpoint: echoes, reports what it was opened with, and can close on request. */
    @Bean
    org.springframework.web.socket.server.standard.ServerEndpointExporter serverEndpointExporter() {
        return new org.springframework.web.socket.server.standard.ServerEndpointExporter();
    }

    @Bean
    Chat chat() { return new Chat(); }

    @jakarta.websocket.server.ServerEndpoint(value = "/secret/chat", subprotocols = { "v2", "v1" }, configurator = Chat.Config.class)
    public static class Chat {
        public static class Config extends jakarta.websocket.server.ServerEndpointConfig.Configurator {
            @Override
            public void modifyHandshake(jakarta.websocket.server.ServerEndpointConfig sec,
                    jakarta.websocket.server.HandshakeRequest request, jakarta.websocket.HandshakeResponse response) {
                List<String> auth = request.getHeaders().get("authorization");
                sec.getUserProperties().put("auth", auth == null || auth.isEmpty() ? "" : auth.get(0));
                sec.getUserProperties().put("query", String.valueOf(request.getQueryString()));
            }
        }

        @jakarta.websocket.OnOpen
        public void open(jakarta.websocket.Session session, jakarta.websocket.EndpointConfig config) throws IOException {
            session.getBasicRemote().sendText("welcome " + config.getUserProperties().get("auth") + " "
                    + config.getUserProperties().get("query") + " " + session.getNegotiatedSubprotocol());
        }

        @jakarta.websocket.OnMessage
        public void text(jakarta.websocket.Session session, String message) throws IOException {
            if (message.equals("bye")) {
                session.close(new jakarta.websocket.CloseReason(jakarta.websocket.CloseReason.CloseCodes.getCloseCode(4001), "done"));
            } else {
                session.getBasicRemote().sendText("echo:" + message);
            }
        }

        @jakarta.websocket.OnMessage
        public void binary(jakarta.websocket.Session session, java.nio.ByteBuffer message) throws IOException {
            session.getBasicRemote().sendBinary(message);
        }
    }

    /** A second servlet: only reachable when the container maps the restored request again (forward mode). */
    @Bean
    ServletRegistrationBean<HttpServlet> rawServlet() {
        ServletRegistrationBean<HttpServlet> bean = new ServletRegistrationBean<>(new HttpServlet() {
            @Override
            protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
                String json = "{\"servlet\":\"raw\",\"servletPath\":\"" + req.getServletPath() + "\",\"pathInfo\":\"" + req.getPathInfo()
                        + "\",\"q\":\"" + req.getParameter("q") + "\"}";
                if (!"/async".equals(req.getPathInfo())) {
                    resp.setContentType("application/json");
                    resp.getWriter().write(json);
                    return;
                }
                AsyncContext async = req.startAsync();
                new Thread(() -> {
                    try {
                        Thread.sleep(50);
                        async.getResponse().setContentType("application/json");
                        async.getResponse().getWriter().write(json);
                    } catch (IOException | InterruptedException e) {
                        throw new IllegalStateException(e);
                    } finally {
                        async.complete();
                    }
                }).start();
            }
        }, "/raw/*");
        bean.setName("rawServlet");
        bean.setAsyncSupported(true);
        return bean;
    }
}
