package io.veilgate.config;

/**
 * Supplies the access token that salts the key schedule. The default reads {@code veilgate.token};
 * declare your own bean to load it from a secret manager or rotate it.
 */
@FunctionalInterface
public interface VeilgateTokenProvider {
    String token();
}
