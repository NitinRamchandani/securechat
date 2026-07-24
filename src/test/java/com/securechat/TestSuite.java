package com.securechat;

import com.securechat.crypto.CryptoUtils;
import com.securechat.protocol.Framer;
import com.securechat.protocol.Message;
import com.securechat.protocol.MessageType;
import com.securechat.protocol.Protocol;
import com.securechat.protocol.ProtocolException;
import com.securechat.server.ChatServer;
import com.securechat.util.RateLimiter;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Test suite with no external dependencies.
 *
 * <p>JUnit would be the normal choice, but this project is built with plain
 * {@code javac} so that it works from a fresh checkout with a JDK and nothing
 * else, which is the situation on most lab machines. The runner below is
 * around forty lines and covers what the tests need: named cases, assertions,
 * a pass and fail count, and a non-zero exit status on failure so CI can use
 * it directly.
 *
 * <pre>
 *   ./scripts/build.sh
 *   java -cp build/classes:build/test-classes com.securechat.TestSuite
 * </pre>
 */
public final class TestSuite {

    // ---- Tiny test harness ----------------------------------------------

    private static final List<String> failures = new ArrayList<>();
    private static int passed = 0;

    private static void test(String name, ThrowingRunnable body) {
        try {
            body.run();
            passed++;
            System.out.printf("  PASS  %s%n", name);
        } catch (Throwable t) {
            failures.add(name + ": " + t);
            System.out.printf("  FAIL  %s%n          %s%n", name, t);
        }
    }

    interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void assertTrue(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static void assertEquals(Object expected, Object actual, String message) {
        if (expected == null ? actual != null : !expected.equals(actual)) {
            throw new AssertionError(message + " (expected " + expected + ", got " + actual + ")");
        }
    }

    private static void assertThrows(Class<? extends Throwable> expected,
                                     ThrowingRunnable body, String message) {
        try {
            body.run();
        } catch (Throwable t) {
            if (expected.isInstance(t)) {
                return;
            }
            throw new AssertionError(message + " (threw " + t.getClass().getSimpleName() + ")");
        }
        throw new AssertionError(message + " (nothing was thrown)");
    }

    // ---- Crypto ----------------------------------------------------------

    private static void cryptoTests() throws Exception {
        System.out.println("\nCrypto");

        SecretKey key = CryptoUtils.generateSessionKey();

        test("AES-GCM round trip preserves plaintext", () -> {
            byte[] plain = "the quick brown fox".getBytes(StandardCharsets.UTF_8);
            byte[] sealed = CryptoUtils.encrypt(key, plain, null);
            byte[] opened = CryptoUtils.decrypt(key, sealed, null);
            assertEquals(new String(plain), new String(opened), "round trip");
        });

        test("ciphertext differs across calls (fresh IV)", () -> {
            byte[] plain = "same input".getBytes(StandardCharsets.UTF_8);
            byte[] a = CryptoUtils.encrypt(key, plain, null);
            byte[] b = CryptoUtils.encrypt(key, plain, null);
            assertTrue(!java.util.Arrays.equals(a, b),
                    "identical ciphertexts means the IV was reused");
        });

        test("flipped ciphertext bit fails authentication", () -> {
            byte[] sealed = CryptoUtils.encrypt(key,
                    "tamper me".getBytes(StandardCharsets.UTF_8), null);
            sealed[sealed.length - 3] ^= 0x01;
            assertThrows(GeneralSecurityException.class,
                    () -> CryptoUtils.decrypt(key, sealed, null),
                    "GCM tag should reject a modified record");
        });

        test("wrong key fails authentication", () -> {
            SecretKey other = CryptoUtils.generateSessionKey();
            byte[] sealed = CryptoUtils.encrypt(key,
                    "secret".getBytes(StandardCharsets.UTF_8), null);
            assertThrows(GeneralSecurityException.class,
                    () -> CryptoUtils.decrypt(other, sealed, null),
                    "decryption under a different key must fail");
        });

        test("AAD mismatch fails authentication", () -> {
            byte[] sealed = CryptoUtils.encrypt(key,
                    "bound".getBytes(StandardCharsets.UTF_8), new byte[]{1, 2, 3});
            assertThrows(GeneralSecurityException.class,
                    () -> CryptoUtils.decrypt(key, sealed, new byte[]{1, 2, 4}),
                    "changing the AAD must invalidate the tag");
        });

        test("truncated record is rejected", () -> {
            byte[] sealed = CryptoUtils.encrypt(key,
                    "cut me short".getBytes(StandardCharsets.UTF_8), null);
            byte[] cut = java.util.Arrays.copyOf(sealed, sealed.length - 4);
            assertThrows(GeneralSecurityException.class,
                    () -> CryptoUtils.decrypt(key, cut, null),
                    "truncation must fail");
        });

        KeyPair pair = CryptoUtils.generateKeyPair();

        test("RSA key wrap round trip", () -> {
            SecretKey session = CryptoUtils.generateSessionKey();
            byte[] wrapped = CryptoUtils.wrapKey(pair.getPublic(), session);
            SecretKey recovered = CryptoUtils.unwrapKey(pair.getPrivate(), wrapped);
            assertTrue(CryptoUtils.constantTimeEquals(session.getEncoded(), recovered.getEncoded()),
                    "unwrapped key must match");
        });

        test("signature verifies and rejects tampering", () -> {
            byte[] data = "transcript".getBytes(StandardCharsets.UTF_8);
            byte[] sig = CryptoUtils.sign(pair.getPrivate(), data);
            assertTrue(CryptoUtils.verify(pair.getPublic(), data, sig), "valid signature");
            data[0] ^= 0x01;
            assertTrue(!CryptoUtils.verify(pair.getPublic(), data, sig),
                    "altered data must not verify");
        });

        test("public key encode and decode round trip", () -> {
            byte[] encoded = CryptoUtils.encodePublicKey(pair.getPublic());
            assertEquals(CryptoUtils.fingerprint(pair.getPublic()),
                    CryptoUtils.fingerprint(CryptoUtils.decodePublicKey(encoded)),
                    "fingerprint must survive encoding");
        });

        test("fingerprint is stable and correctly formatted", () -> {
            String fp = CryptoUtils.fingerprint(pair.getPublic());
            assertEquals(95, fp.length(), "32 bytes as XX:XX... is 95 chars");
            assertTrue(fp.matches("([0-9A-F]{2}:){31}[0-9A-F]{2}"), "hex with colons");
        });

        test("constant time compare is correct", () -> {
            assertTrue(CryptoUtils.constantTimeEquals(new byte[]{1, 2, 3}, new byte[]{1, 2, 3}), "equal");
            assertTrue(!CryptoUtils.constantTimeEquals(new byte[]{1, 2, 3}, new byte[]{1, 2, 4}), "differ");
            assertTrue(!CryptoUtils.constantTimeEquals(new byte[]{1, 2}, new byte[]{1, 2, 3}), "length");
            assertTrue(!CryptoUtils.constantTimeEquals(null, new byte[]{1}), "null");
        });
    }

    // ---- Protocol --------------------------------------------------------

    private static void protocolTests() {
        System.out.println("\nProtocol");

        test("message serialisation round trip", () -> {
            Message original = Message.chat(42, "alice", "dev", "hello there");
            Message decoded = Message.fromBytes(original.toBytes());
            assertEquals(original, decoded, "round trip equality");
        });

        test("unicode body survives round trip", () -> {
            Message original = Message.chat(1, "bob", "lobby", "namaste \u0928\u092E\u0938\u094D\u0924\u0947");
            Message decoded = Message.fromBytes(original.toBytes());
            assertEquals(original.body(), decoded.body(), "UTF-8 body");
        });

        test("oversized username is rejected at encode", () -> {
            String tooLong = "x".repeat(Protocol.MAX_USERNAME_BYTES + 1);
            assertThrows(ProtocolException.class,
                    () -> Message.chat(1, tooLong, "lobby", "hi").toBytes(),
                    "long username");
        });

        test("oversized body is rejected at encode", () -> {
            String tooLong = "x".repeat(Protocol.MAX_BODY_BYTES + 1);
            assertThrows(ProtocolException.class,
                    () -> Message.chat(1, "alice", "lobby", tooLong).toBytes(),
                    "long body");
        });

        test("unknown message type is rejected", () ->
                assertThrows(ProtocolException.class,
                        () -> MessageType.fromWire((byte) 0x66), "bad type byte"));

        test("all message types survive the wire byte round trip", () -> {
            for (MessageType t : MessageType.values()) {
                assertEquals(t, MessageType.fromWire(t.wire()), "type " + t);
            }
        });

        test("framer round trips a payload", () -> {
            ByteArrayOutputStream sink = new ByteArrayOutputStream();
            new Framer(new ByteArrayInputStream(new byte[0]), sink)
                    .writeFrame("payload".getBytes(StandardCharsets.UTF_8));
            byte[] wire = sink.toByteArray();

            byte[] read = new Framer(new ByteArrayInputStream(wire),
                    new ByteArrayOutputStream()).readFrame();
            assertEquals("payload", new String(read, StandardCharsets.UTF_8), "frame body");
        });

        test("framer rejects a bad magic", () -> {
            byte[] wire = new byte[]{0x00, 0x00, 0x00, 0x00, Protocol.VERSION, 0, 0, 0, 0};
            assertThrows(ProtocolException.class,
                    () -> new Framer(new ByteArrayInputStream(wire),
                            new ByteArrayOutputStream()).readFrame(),
                    "bad magic");
        });

        test("framer rejects an absurd declared length", () -> {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            java.io.DataOutputStream out = new java.io.DataOutputStream(head);
            out.writeInt(Protocol.MAGIC);
            out.writeByte(Protocol.VERSION);
            out.writeInt(Integer.MAX_VALUE);
            assertThrows(ProtocolException.class,
                    () -> new Framer(new ByteArrayInputStream(head.toByteArray()),
                            new ByteArrayOutputStream()).readFrame(),
                    "must not attempt a 2 GB allocation");
        });

        test("framer rejects a wrong protocol version", () -> {
            ByteArrayOutputStream head = new ByteArrayOutputStream();
            java.io.DataOutputStream out = new java.io.DataOutputStream(head);
            out.writeInt(Protocol.MAGIC);
            out.writeByte((byte) 99);
            out.writeInt(0);
            assertThrows(ProtocolException.class,
                    () -> new Framer(new ByteArrayInputStream(head.toByteArray()),
                            new ByteArrayOutputStream()).readFrame(),
                    "version mismatch");
        });
    }

    // ---- Rate limiter ----------------------------------------------------

    private static void rateLimiterTests() {
        System.out.println("\nRate limiter");

        test("burst up to capacity is allowed", () -> {
            RateLimiter limiter = new RateLimiter(10);
            for (int i = 0; i < 10; i++) {
                assertTrue(limiter.allow(), "token " + i + " should be available");
            }
        });

        test("exceeding the bucket is refused", () -> {
            RateLimiter limiter = new RateLimiter(5);
            for (int i = 0; i < 5; i++) {
                limiter.allow();
            }
            assertTrue(!limiter.allow(), "sixth immediate call must be refused");
        });

        test("bucket refills over time", () -> {
            RateLimiter limiter = new RateLimiter(100);
            for (int i = 0; i < 100; i++) {
                limiter.allow();
            }
            assertTrue(!limiter.allow(), "drained");
            Thread.sleep(120);
            assertTrue(limiter.allow(), "should have refilled after 120ms at 100/s");
        });

        test("rejects a non-positive rate", () ->
                assertThrows(IllegalArgumentException.class,
                        () -> new RateLimiter(0), "zero rate"));
    }

    // ---- End to end ------------------------------------------------------

    private static void endToEndTests() throws Exception {
        System.out.println("\nEnd to end");

        int port = 15555;
        ChatServer server = new ChatServer(port, false);
        Thread serverThread = new Thread(() -> {
            try {
                server.start();
            } catch (Exception e) {
                // expected on shutdown
            }
        }, "test-server");
        serverThread.setDaemon(true);
        serverThread.start();
        Thread.sleep(2500); // RSA-2048 keygen plus bind

        test("two clients exchange an encrypted message", () -> {
            CountDownLatch bobReady = new CountDownLatch(1);
            CountDownLatch bobGotMessage = new CountDownLatch(1);
            StringBuilder received = new StringBuilder();

            ChatClientHarness bob = new ChatClientHarness("bob", port, m -> {
                if (m.type() == MessageType.CHAT && "alice".equals(m.sender())) {
                    received.append(m.body());
                    bobGotMessage.countDown();
                }
            }, bobReady);

            bob.start();
            assertTrue(bobReady.await(10, TimeUnit.SECONDS), "bob failed to join");

            ChatClientHarness alice = new ChatClientHarness("alice", port,
                    m -> { }, new CountDownLatch(1));
            alice.start();
            Thread.sleep(1500);
            alice.send("ping from alice");

            assertTrue(bobGotMessage.await(10, TimeUnit.SECONDS),
                    "bob did not receive alice's message");
            assertEquals("ping from alice", received.toString(), "message body");

            alice.stop();
            bob.stop();
        });

        test("duplicate username is refused", () -> {
            AtomicInteger errors = new AtomicInteger();
            CountDownLatch first = new CountDownLatch(1);

            ChatClientHarness one = new ChatClientHarness("carol", port, m -> { }, first);
            one.start();
            assertTrue(first.await(10, TimeUnit.SECONDS), "first carol failed to join");

            ChatClientHarness two = new ChatClientHarness("carol", port, m -> {
                if (m.type() == MessageType.ERROR) {
                    errors.incrementAndGet();
                }
            }, new CountDownLatch(1));
            two.start();
            Thread.sleep(2500);

            assertTrue(errors.get() > 0, "second carol should have been refused");
            one.stop();
            two.stop();
        });

        server.stop();
    }

    /** Minimal client wrapper used only by the end to end tests. */
    private static final class ChatClientHarness {
        private final com.securechat.client.ChatClient client;

        ChatClientHarness(String user, int port, Consumer<Message> onMessage,
                          CountDownLatch joined) {
            this.client = new com.securechat.client.ChatClient(
                    "127.0.0.1", port, user, "lobby",
                    new com.securechat.client.ChatClient.Listener() {
                        @Override
                        public void onConnected(String fingerprint) {
                        }

                        @Override
                        public void onMessage(Message message) {
                            if (message.type() == MessageType.JOIN_ACK) {
                                joined.countDown();
                            }
                            onMessage.accept(message);
                        }

                        @Override
                        public void onRoster(String room, String[] members) {
                        }

                        @Override
                        public void onDisconnected(String reason) {
                        }

                        @Override
                        public void onError(String reason) {
                            onMessage.accept(Message.error(0, reason));
                        }
                    });
        }

        void start() throws Exception {
            client.connect();
        }

        void send(String text) throws Exception {
            client.sendChat(text);
        }

        void stop() {
            client.close();
        }
    }

    // ---- Runner ----------------------------------------------------------

    public static void main(String[] args) throws Exception {
        long start = System.currentTimeMillis();
        System.out.println("SecureChat test suite");

        cryptoTests();
        protocolTests();
        rateLimiterTests();

        boolean skipNetwork = args.length > 0 && args[0].equals("--no-network");
        if (skipNetwork) {
            System.out.println("\nEnd to end: skipped (--no-network)");
        } else {
            endToEndTests();
        }

        long elapsed = System.currentTimeMillis() - start;
        System.out.printf("%n%d passed, %d failed in %.1fs%n",
                passed, failures.size(), elapsed / 1000.0);

        if (!failures.isEmpty()) {
            System.out.println("\nFailures:");
            failures.forEach(f -> System.out.println("  " + f));
            System.exit(1);
        }
    }
}
