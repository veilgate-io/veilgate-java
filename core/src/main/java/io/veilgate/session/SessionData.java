package io.veilgate.session;

/** What the gateway must remember about one tunnel session. Keys are 32 bytes each. */
public record SessionData(String suiteId, byte[] c2s, byte[] s2c, byte[] chan, boolean authenticated) {}
