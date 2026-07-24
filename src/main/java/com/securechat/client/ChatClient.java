package com.securechat.client;

import com.securechat.crypto.CryptoUtils;
import com.securechat.crypto.SecureChannel;
import com.securechat.protocol.Message;
import com.securechat.protocol.MessageType;
import com.securechat.protocol.Protocol;
import com.securechat.util.Log;

import java.io.EOFException;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Transport-agnostic client core.
 *
 * <p>Holds no UI. It exposes a {@link Listener} callback interface so the same
 * class backs the console client and the Android service without change. On
 * Android the listener implementation marshals to the main thread; on the
 * console it prints. Nothing in here knows the difference.
 *
 * <p>Two threads: the caller's thread sends, an internal reader thread
 * receives. That split is what allows an incoming message to appear while the
 * user is mid-way through typing.
 */
public final class ChatClient implements AutoCloseable {

    /** Callbacks fire on the reader thread. Marshal before touching UI. */
    public interface Listener {
        void onConnected(String serverFingerprint);

        void onMessage(Message message);

        void onRoster(String room, String[] members);

        void onDisconnected(String reason);

        default void onError(String reason) {
            onMessage(Message.error(0, reason));
        }
    }

    private final String host;
    private final int port;
    private final String username;
    private final String room;
    private final Listener listener;

    private KeyPair keys;
    private SecureChannel channel;
    private Thread reader;
    private Thread keepalive;
    private volatile boolean running;
    private final AtomicLong seq = new AtomicLong();

    public ChatClient(String host, int port, String username, String room, Listener listener) {
        this.host = host;
        this.port = port;
        this.username = username;
        this.room = room;
        this.listener = listener;
    }

    // ---- Connection ------------------------------------------------------

    public void connect() throws IOException, GeneralSecurityException {
        Log.info("generating client identity key ...");
        keys = CryptoUtils.generateKeyPair();

        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), 10_000);

        channel = new SecureChannel(socket, keys);
        channel.handshakeAsClient();

        running = true;
        listener.onConnected(channel.peerFingerprint());

        reader = new Thread(this::readLoop, "client-reader");
        reader.setDaemon(true);
        reader.start();

        keepalive = new Thread(this::keepaliveLoop, "client-keepalive");
        keepalive.setDaemon(true);
        keepalive.start();

        channel.send(Message.join(seq.incrementAndGet(), username, room));
    }

    private void readLoop() {
        String reason = "connection closed";
        try {
            while (running) {
                Message in;
                try {
                    in = channel.receive();
                } catch (SocketTimeoutException ste) {
                    continue; // keepalive thread handles liveness
                }

                switch (in.type()) {
                    case ROSTER -> {
                        String body = in.body();
                        String[] members = body.isEmpty() ? new String[0] : body.split(",");
                        listener.onRoster(in.room(), members);
                    }
                    case PING -> send(MessageType.PONG, "", "");
                    case PONG -> { /* liveness confirmed */ }
                    case ERROR -> listener.onError(in.body());
                    default -> listener.onMessage(in);
                }
            }
        } catch (EOFException eof) {
            reason = "server closed the connection";
        } catch (IOException e) {
            reason = "network error: " + e.getMessage();
        } catch (GeneralSecurityException e) {
            reason = "message failed authentication: " + e.getMessage();
        } finally {
            running = false;
            listener.onDisconnected(reason);
        }
    }

    private void keepaliveLoop() {
        while (running) {
            try {
                Thread.sleep(Protocol.KEEPALIVE_SECONDS * 1000L);
                if (running) {
                    send(MessageType.PING, "", "");
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                return;
            } catch (Exception e) {
                return; // read loop will report the disconnect
            }
        }
    }

    // ---- Sending ---------------------------------------------------------

    public void sendChat(String text) throws IOException, GeneralSecurityException {
        send(MessageType.CHAT, "", text);
    }

    public void sendPrivate(String target, String text)
            throws IOException, GeneralSecurityException {
        send(MessageType.PRIVATE, target, text);
    }

    public void requestRoster() throws IOException, GeneralSecurityException {
        send(MessageType.ROSTER, "", "");
    }

    public void leave() {
        try {
            send(MessageType.LEAVE, "", "");
        } catch (Exception ignored) {
            // leaving anyway
        }
        close();
    }

    private void send(MessageType type, String target, String body)
            throws IOException, GeneralSecurityException {
        if (!running || channel == null) {
            throw new IOException("not connected");
        }
        channel.send(new Message(type, seq.incrementAndGet(), System.currentTimeMillis(),
                username, room, target, body));
    }

    // ---- State -----------------------------------------------------------

    public boolean isConnected() {
        return running && channel != null && channel.isEstablished();
    }

    public String serverFingerprint() {
        return channel == null ? "" : channel.peerFingerprint();
    }

    public String username() {
        return username;
    }

    @Override
    public void close() {
        running = false;
        if (reader != null) {
            reader.interrupt();
        }
        if (keepalive != null) {
            keepalive.interrupt();
        }
        if (channel != null) {
            channel.close();
        }
    }
}
