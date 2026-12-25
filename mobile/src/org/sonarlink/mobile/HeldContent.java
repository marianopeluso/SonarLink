package org.sonarlink.mobile;

/**
 * The last encrypted content received over sound, until it is opened, saved, copied or discarded. It is the
 * only thing that survives the app lock: always encrypted, in memory only and for a limited time, because
 * nothing else holds it and sending it again takes minutes. No Android imports: testable on a desktop JVM.
 */
final class HeldContent {
    static final long KEEP_MS = 10 * 60 * 1000L;

    private byte[] container;
    private long receivedAt;

    /** now: a clock that also counts while the phone sleeps (elapsedRealtime). */
    void hold(byte[] encrypted, long now) {
        container = encrypted;
        receivedAt = now;
    }

    /** The content, or null when there is none or its time is over (it is then forgotten). */
    byte[] get(long now) {
        if (container != null && now - receivedAt >= KEEP_MS) container = null;
        return container;
    }

    /** Milliseconds left, 0 when there is nothing. */
    long left(long now) {
        return get(now) == null ? 0 : KEEP_MS - (now - receivedAt);
    }

    void forget() {
        container = null;
    }
}
