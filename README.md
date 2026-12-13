# veilgate-java

Post-quantum encrypted tunnel for JVM servers. Add one dependency and one property, and browsers
using [`@veilgate-io/client`](https://github.com/veilgate-io/veilgate-js) talk to your application
through a hybrid ML-KEM key exchange and AES-256-GCM records, inside the existing HTTPS connection.

The server opens each record, **restores the original method, path, headers and body**, and lets
the request continue. Routes, filters, security rules and controllers see an ordinary request, so
nothing behind the tunnel changes. The response is sealed on the way back.

| suite | KEM | NIST level |
|---|---|---|
| `hybrid-768` (default) | ML-KEM-768 + X25519 (X-Wing) | 3 |
| `hybrid-1024` | ML-KEM-1024 + P-384 | 5 |

The wire protocol is specified in [veilgate-io/spec](https://github.com/veilgate-io/spec).

## Artifacts

All under the group `io.github.veilgate-io` on Maven Central.

| artifact | use it for |
|---|---|
| `veilgate-webflux` | Spring Cloud Gateway and any Spring WebFlux application (reactive `WebFilter`). |
| `veilgate-servlet` | Spring MVC, Spring Cloud Gateway Server MVC, and plain Jakarta Servlet containers: Tomcat 10.1+, Jetty 12, Undertow (a `jakarta.servlet.Filter`). |
| `veilgate-core` | The protocol itself: suites, key schedule, records, settings, session store interfaces. No web framework. Pulled in by the other two; depend on it directly only to build your own integration. |

Requirements: JDK 17 or later (tested on 17, 21, 23, 24 and 25). The Spring integrations target
Spring Boot 3.x. `veilgate-servlet` needs Servlet 6 (`jakarta.servlet`, not `javax.servlet`).
Runtime dependencies are BouncyCastle (`bcprov-jdk18on`) and Jackson.

## Install

Pick the artifact that matches your stack.

Gradle:

```groovy
dependencies {
    implementation 'io.github.veilgate-io:veilgate-servlet:0.1.0'   // Spring MVC, servlet containers
    // or
    implementation 'io.github.veilgate-io:veilgate-webflux:0.1.0'   // Spring Cloud Gateway, WebFlux
}
```

Maven:

```xml
<dependency>
  <groupId>io.github.veilgate-io</groupId>
  <artifactId>veilgate-servlet</artifactId>   <!-- or veilgate-webflux -->
  <version>0.1.0</version>
</dependency>
```

## Configure (Spring Boot)

```yaml
veilgate:
  token: ${VEILGATE_TOKEN}      # shared access token; never sent over the wire
```

That is the whole setup. Auto-configuration registers the filter, which serves `POST /pq/hello`
and `POST /pq/call` ahead of route matching, security and your controllers.

All properties:

| property | default | |
|---|---|---|
| `veilgate.enabled` | `true` | Turn the tunnel on or off. With `false` nothing is registered: no endpoints, and protected paths are not enforced. |
| `veilgate.token` | required | Salts the key schedule. A client with a different token cannot open the tunnel. |
| `veilgate.base-path` | `/pq` | Where `/hello` and `/call` live. |
| `veilgate.min-level` | `3` | Minimum NIST level a client must negotiate: `3` or `5`. |
| `veilgate.protected-paths` | none | Patterns (`/api/auth/**`) reachable only through the tunnel. Plain requests get `403 tunnel_required`. |
| `veilgate.session-store` | `memory` | `memory` for one instance, `redis` for several. |
| `veilgate.session-ttl` | `24h` | Idle lifetime of an authenticated session. |
| `veilgate.pending-ttl` | `60s` | Lifetime of a session that has not yet sent a valid record. |
| `veilgate.seen-max` | `1024` | Replay window, in counters per session. |
| `veilgate.max-body-size` | `1048576` | Largest tunnelled request body, in bytes. |
| `veilgate.lockout.max-failures` | `10` | Failed records per client address before `429`. `0` disables. |
| `veilgate.lockout.duration` | `15m` | Counting window and lock duration. |
| `veilgate.cors.allowed-origins` | none | Origins allowed to call the tunnel endpoints from a browser (`*` for any). |
| `veilgate.cors.allow-credentials` | `false` | Send `Access-Control-Allow-Credentials`. |
| `veilgate.redis.key-prefix` | `veilgate:` | Prefix of every Redis key. |
| `veilgate.servlet.forward` | `false` | `veilgate-servlet` only, see [Servlet specifics](#servlet-specifics). |

### Turn it on or off per environment

`veilgate.enabled` switches the whole integration. A common setup keeps it off for local
development and on everywhere else, with Spring profiles:

```yaml
# application.yml
veilgate:
  enabled: false                # default: off (local development, tests)
  protected-paths:
    - /api/auth/**

---
spring:
  config:
    activate:
      on-profile: prod
veilgate:
  enabled: true
  token: ${VEILGATE_TOKEN}
```

Start with `--spring.profiles.active=prod` (or `SPRING_PROFILES_ACTIVE=prod`) to enable the tunnel.
It can also be flipped without a profile: `VEILGATE_ENABLED=false`, or `--veilgate.enabled=false`.
While it is off the application needs no token, `/pq/*` does not exist, and the protected paths are
reachable in plaintext, so keep the client's tunnel switched off in the same environments.

### Protect only the sensitive endpoints

```yaml
veilgate:
  token: ${VEILGATE_TOKEN}
  protected-paths:
    - /api/auth/**
    - /api/payments/**
```

Everything else stays reachable over plain HTTPS as before, and the listed paths are refused unless
they arrive through the tunnel. Give the client the same list in its `only` option.

### Session stores

| `veilgate.session-store` | sessions live | use it when |
|---|---|---|
| `memory` (default) | in the JVM | there is one instance. Sessions end with the process; clients handshake again. |
| `redis` | in Redis | several instances share traffic. Any instance can open any session's records. |

```yaml
veilgate:
  session-store: redis
spring:
  data:
    redis:
      host: redis.internal
```

Add `spring-boot-starter-data-redis` (servlet) or `spring-boot-starter-data-redis-reactive`
(WebFlux) to your application. Both integrations use the same key layout, so a servlet application
and a gateway can share sessions through one Redis. Session keys are stored in Redis as they are:
treat that Redis as part of the trust boundary (private network, AUTH, TLS).

For another backend, expose your own bean: `SyncSessionStore` (servlet) or `SessionStore` (WebFlux).

### Token from a secret manager

```java
@Bean
VeilgateTokenProvider veilgateTokenProvider(SecretClient secrets) {
    return () -> secrets.get("veilgate-token");
}
```

## Servlet specifics

The filter is registered at `Ordered.HIGHEST_PRECEDENCE + 10` for the `REQUEST` and `ASYNC`
dispatcher types, so Spring Security and everything after it see the restored request (including an
`Authorization` header sent inside the tunnel). To change the mapping or order, declare your own
`FilterRegistrationBean` named `veilgateFilterRegistration`.

There are two ways to hand the restored request to the application:

- **Chain (default).** The rest of the filter chain runs with the restored request. This is right
  when one servlet mapped to `/` serves the application, which is the case for Spring MVC.
- **Forward (`veilgate.servlet.forward=true`).** The restored request is forwarded through a
  `RequestDispatcher`, so the container maps it to a servlet again. Use it when several servlets
  with their own URL mappings sit behind the tunnel. Filters that must see tunnelled requests then
  have to be mapped for the `FORWARD` dispatcher type.

Asynchronous handlers (`Callable`, `DeferredResult`, `CompletableFuture`, `AsyncContext`) are
supported: the response is sealed when asynchronous processing ends.

### Plain servlet container (`web.xml`)

Without Spring, put `veilgate-servlet`, `veilgate-core`, `bcprov-jdk18on` and Jackson
(`jackson-databind`) in `WEB-INF/lib` and declare the filter first:

```xml
<filter>
  <filter-name>veilgate</filter-name>
  <filter-class>io.veilgate.servlet.VeilgateServletFilter</filter-class>
  <async-supported>true</async-supported>
  <init-param>
    <param-name>token-env</param-name>          <!-- name of the environment variable holding the token -->
    <param-value>VEILGATE_TOKEN</param-value>
  </init-param>
  <init-param>
    <param-name>protected-paths</param-name>
    <param-value>/api/auth/**, /api/payments/**</param-value>
  </init-param>
  <init-param>
    <param-name>forward</param-name>            <!-- several servlets behind the tunnel -->
    <param-value>true</param-value>
  </init-param>
</filter>
<filter-mapping>
  <filter-name>veilgate</filter-name>
  <url-pattern>/*</url-pattern>
  <dispatcher>REQUEST</dispatcher>
  <dispatcher>ASYNC</dispatcher>
</filter-mapping>
```

| init-param | default | |
|---|---|---|
| `token` | | The access token itself. |
| `token-env` | | Name of an environment variable that holds the token. One of `token` / `token-env` is required. |
| `enabled` | `true` | `false` makes the filter pass everything through. |
| `base-path` | `/pq` | |
| `min-level` | `3` | |
| `protected-paths` | none | Comma-separated patterns. |
| `forward` | `false` | |
| `allowed-origins` | none | Comma-separated origins. |
| `max-body-size` | `1048576` | |

Sessions are kept in memory in this setup. For anything else, construct the filter yourself:
`new VeilgateServletFilter(properties, sessionStore, tokenProvider, new HybridKem(new SecureRandom()))`.

## Where it fits

Veilgate is a second layer under TLS, not a replacement for it.

1. Enable hybrid key exchange in TLS 1.3 (`X25519MLKEM768`) at your reverse proxy or CDN first.
   It is the cheapest post-quantum defence and covers every request.
2. Use Veilgate for what that leaves open: TLS that ends at a CDN or proxy in front of the server,
   clients and middleboxes you do not control, and confidentiality bound to your own token. Apply it
   to the endpoints that need long-term confidentiality rather than to everything.
3. The KEM runs once per session. Every call after the handshake costs one AES-GCM record with
   24 bytes of overhead. Keep the outer connection alive (HTTP/2 or HTTP/3) and share sessions
   through Redis when you run more than one instance.

Limits to know about:

- The response is buffered so it can be sealed as one record. Streaming responses (SSE, large
  downloads) should stay outside the tunnel.
- Request and response bodies are JSON values or text.
- One shared token is used for every client. Per-user authentication stays where it is today:
  send `Authorization` inside the tunnel and the server restores it.
- The lockout counts failures per remote address as the server sees it. Behind a reverse proxy,
  make the container report the real client address (`server.forward-headers-strategy`,
  Tomcat's `RemoteIpValve`).

## Build and test

```sh
./gradlew build                # compiles and tests all three modules
./gradlew test -PtestJdk=25    # run the tests on another installed JDK
```

The tests include known-answer vectors generated by the JS client and, for the servlet filter, a
real application on embedded Tomcat driven by a Java test client that performs the client side of
the protocol.

## Releasing

Pushing a tag `v<version>` (for example `v0.1.0`) runs `.github/workflows/release.yml`: it builds,
publishes the three artifacts to Maven Central with that version, and attaches the jars to a GitHub
Release. It needs these repository secrets and stops with an error if one is missing:

| secret | |
|---|---|
| `MAVEN_CENTRAL_USERNAME` | User token name from the Central Publisher Portal. |
| `MAVEN_CENTRAL_PASSWORD` | User token password from the Central Publisher Portal. |
| `SIGNING_KEY` | ASCII-armored GPG private key (`gpg --export-secret-keys --armor <key id>`). |
| `SIGNING_KEY_PASSWORD` | Passphrase of that key. |

## License

[Apache License 2.0](./LICENSE)
