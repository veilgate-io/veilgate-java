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

        @GetMapping("/boom")
        String boom() { throw new IllegalStateException("boom"); }

        @GetMapping("/secret/data")
        Map<String, Object> secret() { return Map.of("secret", 42); }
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
