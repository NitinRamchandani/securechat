package com.securechat.util;

/**
 * Token bucket, one instance per connection.
 *
 * <p>Refills continuously rather than on a fixed tick, so a client that sends
 * one message every 200 ms is never throttled while a client that sends fifty
 * at once is. Bucket depth equals the per-second rate, which allows a short
 * burst (someone pasting a few lines) without allowing a sustained flood.
 */
public final class RateLimiter {

    private final double ratePerSecond;
    private final double capacity;
    private double tokens;
    private long lastRefillNanos;

    public RateLimiter(double ratePerSecond) {
        this(ratePerSecond, ratePerSecond);
    }

    public RateLimiter(double ratePerSecond, double burstCapacity) {
        if (ratePerSecond <= 0) {
            throw new IllegalArgumentException("rate must be positive");
        }
        this.ratePerSecond = ratePerSecond;
        this.capacity = Math.max(burstCapacity, 1);
        this.tokens = this.capacity;
        this.lastRefillNanos = System.nanoTime();
    }

    /** @return true if the caller may proceed, false if it should be throttled */
    public synchronized boolean allow() {
        return allow(1);
    }

    public synchronized boolean allow(int cost) {
        refill();
        if (tokens >= cost) {
            tokens -= cost;
            return true;
        }
        return false;
    }

    /** Tokens currently available, for tests and metrics. */
    public synchronized double available() {
        refill();
        return tokens;
    }

    private void refill() {
        long now = System.nanoTime();
        double elapsedSeconds = (now - lastRefillNanos) / 1_000_000_000.0;
        if (elapsedSeconds <= 0) {
            return;
        }
        tokens = Math.min(capacity, tokens + elapsedSeconds * ratePerSecond);
        lastRefillNanos = now;
    }
}
