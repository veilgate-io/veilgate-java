package io.veilgate.servlet;

import java.security.SecureRandom;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.StringRedisTemplate;

import io.veilgate.config.VeilgateProperties;
import io.veilgate.config.VeilgateTokenProvider;
import io.veilgate.crypto.HybridKem;
import io.veilgate.session.InMemorySyncSessionStore;
import io.veilgate.session.SyncSessionStore;
import jakarta.servlet.DispatcherType;

/**
 * Registers the tunnel filter in any servlet-based Spring Boot application (Spring MVC, Spring Cloud
 * Gateway Server MVC). Switched off as a whole by {@code veilgate.enabled=false}.
 */
@AutoConfiguration(afterName = {
        "org.springframework.boot.autoconfigure.data.redis.RedisAutoConfiguration",
        "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration" })
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "veilgate", name = "enabled", matchIfMissing = true)
@EnableConfigurationProperties(VeilgateProperties.class)
public class VeilgateServletAutoConfiguration {

    /** Name of the {@link FilterRegistrationBean}; declare your own bean with this name to change the mapping or order. */
    public static final String REGISTRATION_BEAN_NAME = "veilgateFilterRegistration";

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
    @ConditionalOnClass(StringRedisTemplate.class)
    @ConditionalOnProperty(prefix = "veilgate", name = "session-store", havingValue = "redis")
    static class RedisStoreConfiguration {
        @Bean
        @ConditionalOnMissingBean(SyncSessionStore.class)
        SyncSessionStore veilgateRedisSessionStore(RedisConnectionFactory factory, VeilgateProperties props) {
            return new RedisSyncSessionStore(new StringRedisTemplate(factory), props.getRedis().getKeyPrefix(), props.getMaxLifetime());
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "veilgate", name = "session-store", havingValue = "memory", matchIfMissing = true)
    static class MemoryStoreConfiguration {
        @Bean
        @ConditionalOnMissingBean(SyncSessionStore.class)
        SyncSessionStore veilgateInMemorySessionStore(VeilgateProperties props) {
            return new InMemorySyncSessionStore(System::currentTimeMillis, props.getMaxLifetime(), props.getMaxPending());
        }
    }

    @Bean
    @ConditionalOnMissingBean
    VeilgateServletFilter veilgateServletFilter(VeilgateProperties props, SyncSessionStore store, VeilgateTokenProvider tokens) {
        return new VeilgateServletFilter(props, store, tokens, new HybridKem(new SecureRandom()));
    }

    /** Ahead of everything that should see the restored request (security, MVC); REQUEST and ASYNC dispatches. */
    @Bean(name = REGISTRATION_BEAN_NAME)
    @ConditionalOnMissingBean(name = REGISTRATION_BEAN_NAME)
    FilterRegistrationBean<VeilgateServletFilter> veilgateFilterRegistration(VeilgateServletFilter filter) {
        FilterRegistrationBean<VeilgateServletFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setName("veilgateFilter");
        registration.addUrlPatterns("/*");
        registration.setOrder(Ordered.HIGHEST_PRECEDENCE + 10);
        registration.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ASYNC);
        registration.setAsyncSupported(true);
        return registration;
    }
}
