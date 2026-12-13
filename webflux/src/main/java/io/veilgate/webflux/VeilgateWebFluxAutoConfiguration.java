package io.veilgate.webflux;

import java.security.SecureRandom;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.ReactiveRedisConnectionFactory;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;

import io.veilgate.config.VeilgateProperties;
import io.veilgate.crypto.HybridKem;
import io.veilgate.config.VeilgateTokenProvider;

/** Registers the tunnel filter in any reactive (WebFlux / Spring Cloud Gateway) application. */
@AutoConfiguration(afterName = {
        "org.springframework.boot.autoconfigure.data.redis.RedisReactiveAutoConfiguration",
        "org.springframework.boot.data.redis.autoconfigure.DataRedisReactiveAutoConfiguration" })
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
@ConditionalOnProperty(prefix = "veilgate", name = "enabled", matchIfMissing = true)
@EnableConfigurationProperties(VeilgateProperties.class)
public class VeilgateWebFluxAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    VeilgateTokenProvider veilgateTokenProvider(VeilgateProperties props) {
        String token = props.getToken();
        if (token == null || token.isBlank()) {
            throw new IllegalStateException("veilgate.token is not set. Set it (e.g. veilgate.token=${VEILGATE_TOKEN}), "
                    + "declare a VeilgateTokenProvider bean, or disable the tunnel with veilgate.enabled=false.");
        }
        return () -> token;
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(ReactiveStringRedisTemplate.class)
    @ConditionalOnProperty(prefix = "veilgate", name = "session-store", havingValue = "redis")
    static class RedisStoreConfiguration {
        @Bean
        @ConditionalOnMissingBean(SessionStore.class)
        SessionStore veilgateRedisSessionStore(ReactiveRedisConnectionFactory factory, VeilgateProperties props) {
            return new RedisSessionStore(new ReactiveStringRedisTemplate(factory), props.getRedis().getKeyPrefix());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "veilgate", name = "session-store", havingValue = "memory", matchIfMissing = true)
    static class MemoryStoreConfiguration {
        @Bean
        @ConditionalOnMissingBean(SessionStore.class)
        SessionStore veilgateInMemorySessionStore() {
            return new InMemorySessionStore();
        }
    }

    @Bean
    @ConditionalOnMissingBean
    VeilgateWebFilter veilgateWebFilter(VeilgateProperties props, SessionStore store, VeilgateTokenProvider tokens) {
        return new VeilgateWebFilter(props, store, tokens, new HybridKem(new SecureRandom()));
    }
}
