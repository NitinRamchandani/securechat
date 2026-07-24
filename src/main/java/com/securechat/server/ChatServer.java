package com.securechat.server;

import com.securechat.crypto.CryptoUtils;
import com.securechat.protocol.Protocol;
import com.securechat.util.Log;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Multi-user chat server.
 *
 * <p>Threading model: one accept loop, one bounded thread pool, one thread per
 * connected client. This is thread-per-connection rather than NIO because at
 * the target scale (a lab, tens of clients) the blocking model is
 * substantially easier to reason about and to demonstrate, and the thread
 * count stays bounded by {@link Protocol#MAX_CLIENTS} either way. An NIO
 * rewrite would matter somewhere north of a few thousand concurrent sockets.
 *
 * <p>A UDP {@link PresenceBeacon} runs alongside so clients on the same LAN
 * can find the server without being told its address.
 *
 * <pre>
 *   java -cp build/classes com.securechat.server.ChatServer
 *   java -cp build/classes com.securechat.server.ChatServer --port 5555 --no-beacon
 * </pre>
 */
public final class ChatServer {

    private final int tcpPort;
    private final boolean beaconEnabled;
    private final RoomRegistry registry = new RoomRegistry();
    private final AtomicInteger connectionCount = new AtomicInteger();

    private ServerSocket serverSocket;
    private ExecutorService pool;
    private PresenceBeacon beacon;
    private KeyPair serverKeys;
    private volatile boolean running;

    public ChatServer(int tcpPort, boolean beaconEnabled) {
        this.tcpPort = tcpPort;
        this.beaconEnabled = beaconEnabled;
    }

    public void start() throws IOException, GeneralSecurityException {
        Log.info("generating RSA-%d server identity ...", CryptoUtils.RSA_KEY_BITS);
        serverKeys = CryptoUtils.generateKeyPair();
        Log.info("server key fingerprint: %s", CryptoUtils.fingerprint(serverKeys.getPublic()));
        Log.info("clients should verify this fingerprint out of band");

        serverSocket = new ServerSocket();
        serverSocket.setReuseAddress(true);
        serverSocket.bind(new InetSocketAddress(tcpPort), 64);

        pool = Executors.newFixedThreadPool(Protocol.MAX_CLIENTS, namedThreads("client"));
        running = true;

        if (beaconEnabled) {
            beacon = new PresenceBeacon(Protocol.DEFAULT_UDP_PORT, tcpPort, registry);
            beacon.start();
        }

        Runtime.getRuntime().addShutdownHook(new Thread(this::stop, "shutdown"));

        Log.info("listening on TCP %d, capacity %d clients", tcpPort, Protocol.MAX_CLIENTS);
        acceptLoop();
    }

    private void acceptLoop() {
        while (running) {
            Socket socket;
            try {
                socket = serverSocket.accept();
            } catch (IOException e) {
                if (running) {
                    Log.error("accept failed: %s", e.getMessage());
                }
                break; // socket closed by stop()
            }

            if (connectionCount.get() >= Protocol.MAX_CLIENTS) {
                Log.warn("at capacity, refusing %s", socket.getRemoteSocketAddress());
                closeQuietly(socket);
                continue;
            }

            connectionCount.incrementAndGet();
            Log.info("accepted %s (%d open)",
                    socket.getRemoteSocketAddress(), connectionCount.get());

            ClientHandler handler = new ClientHandler(socket, serverKeys, registry);
            try {
                pool.execute(() -> {
                    try {
                        handler.run();
                    } finally {
                        connectionCount.decrementAndGet();
                    }
                });
            } catch (RejectedExecutionException ree) {
                connectionCount.decrementAndGet();
                Log.warn("pool rejected connection, closing");
                closeQuietly(socket);
            }
        }
    }

    public void stop() {
        if (!running) {
            return;
        }
        running = false;
        Log.info("shutting down");

        if (beacon != null) {
            beacon.stop();
        }
        closeQuietly(serverSocket);

        if (pool != null) {
            pool.shutdown();
            try {
                if (!pool.awaitTermination(5, TimeUnit.SECONDS)) {
                    pool.shutdownNow();
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                pool.shutdownNow();
            }
        }
        Log.info("stopped");
    }

    public RoomRegistry registry() {
        return registry;
    }

    public int port() {
        return serverSocket != null ? serverSocket.getLocalPort() : tcpPort;
    }

    private static ThreadFactory namedThreads(String prefix) {
        AtomicInteger n = new AtomicInteger();
        return r -> {
            Thread t = new Thread(r, prefix + "-" + n.incrementAndGet());
            t.setDaemon(false);
            return t;
        };
    }

    private static void closeQuietly(java.io.Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException ignored) {
            // closing anyway
        }
    }

    // ---- Entry point -----------------------------------------------------

    public static void main(String[] args) {
        int port = Protocol.DEFAULT_TCP_PORT;
        boolean beacon = true;

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--port", "-p" -> {
                    if (i + 1 >= args.length) {
                        usage("--port needs a value");
                        return;
                    }
                    port = Integer.parseInt(args[++i]);
                }
                case "--no-beacon" -> beacon = false;
                case "--verbose", "-v" -> Log.setLevel(Log.Level.DEBUG);
                case "--help", "-h" -> {
                    usage(null);
                    return;
                }
                default -> {
                    usage("unknown argument " + args[i]);
                    return;
                }
            }
        }

        try {
            new ChatServer(port, beacon).start();
        } catch (IOException e) {
            Log.error("could not start: %s", e.getMessage());
            System.exit(1);
        } catch (GeneralSecurityException e) {
            Log.error("crypto initialisation failed: %s", e.getMessage());
            System.exit(1);
        }
    }

    private static void usage(String error) {
        if (error != null) {
            System.err.println("error: " + error);
        }
        System.out.println("""
                Usage: ChatServer [options]

                  -p, --port <n>   TCP listen port (default 5555)
                      --no-beacon  disable UDP LAN discovery
                  -v, --verbose    debug logging
                  -h, --help       this text
                """);
    }
}
