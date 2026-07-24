package com.securechat.server;

import com.securechat.crypto.SecureChannel;
import com.securechat.protocol.Message;
import com.securechat.protocol.MessageType;
import com.securechat.protocol.Protocol;
import com.securechat.util.Log;
import com.securechat.util.RateLimiter;

import java.io.EOFException;
import java.io.IOException;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Serves one connected client on its own thread.
 *
 * <p>Lifecycle: handshake, then JOIN, then a read loop until the peer leaves
 * or faults. Everything the client sends is treated as hostile until it has
 * been validated, and the sender field on every outbound message is
 * overwritten with the username the server assigned rather than trusted from
 * the client, which is what stops one user impersonating another.
 */
public final class ClientHandler implements Runnable {

    private static final Pattern SAFE_NAME = Pattern.compile("^[A-Za-z0-9_.-]{2,32}$");

    private final Socket socket;
    private final KeyPair serverKeys;
    private final RoomRegistry registry;
    private final RateLimiter limiter = new RateLimiter(Protocol.RATE_LIMIT_PER_SECOND);

    private SecureChannel channel;
    private volatile boolean running = true;
    private volatile String username = "";
    private volatile String room = "";
    private long outboundCounter = 0;

    public ClientHandler(Socket socket, KeyPair serverKeys, RoomRegistry registry) {
        this.socket = socket;
        this.serverKeys = serverKeys;
        this.registry = registry;
    }

    @Override
    public void run() {
        String remote = socket.getRemoteSocketAddress().toString();
        try {
            channel = new SecureChannel(socket, serverKeys);
            channel.handshakeAsServer();
            Log.info("handshake complete with %s, peer key %s",
                    remote, channel.peerFingerprint().substring(0, 23));

            if (!handleJoin()) {
                return;
            }

            readLoop();

        } catch (EOFException eof) {
            Log.info("%s disconnected", describe());
        } catch (SocketTimeoutException ste) {
            Log.info("%s timed out after %ds idle", describe(), Protocol.READ_TIMEOUT_SECONDS);
        } catch (IOException ioe) {
            Log.warn("%s I/O error: %s", describe(), ioe.getMessage());
        } catch (GeneralSecurityException gse) {
            Log.warn("%s crypto failure, dropping: %s", describe(), gse.getMessage());
        } catch (RuntimeException re) {
            Log.error("%s unexpected: %s", describe(), re);
        } finally {
            shutdown();
        }
    }

    // ---- Join ------------------------------------------------------------

    private boolean handleJoin() throws IOException, GeneralSecurityException {
        Message join = channel.receive();
        if (join.type() != MessageType.JOIN) {
            reject("first message must be JOIN");
            return false;
        }

        String requestedUser = join.sender().trim();
        String requestedRoom = join.room().trim();

        if (!SAFE_NAME.matcher(requestedUser).matches()) {
            reject("username must be 2-32 chars of A-Z a-z 0-9 . _ -");
            return false;
        }
        if (requestedRoom.isEmpty()) {
            requestedRoom = "lobby";
        }
        if (requestedRoom.length() > Protocol.MAX_ROOM_BYTES) {
            reject("room name too long");
            return false;
        }

        if (!registry.register(requestedUser, this)) {
            reject("username already in use");
            return false;
        }

        this.username = requestedUser;
        this.room = requestedRoom;
        registry.join(room, username);

        send(new Message(MessageType.JOIN_ACK, 0, System.currentTimeMillis(),
                "server", room, username,
                "joined " + room + " as " + username));

        sendRoster();
        announce(username + " joined " + room);
        Log.info("%s joined room '%s'. %s", username, room, registry.summary());
        return true;
    }

    // ---- Read loop -------------------------------------------------------

    private void readLoop() throws IOException, GeneralSecurityException {
        while (running && !socket.isClosed()) {
            Message in;
            try {
                in = channel.receive();
            } catch (SocketTimeoutException ste) {
                send(Message.control(MessageType.PING, ++outboundCounter, ""));
                continue;
            }

            if (!limiter.allow()) {
                Log.warn("%s rate limited", describe());
                send(Message.error(++outboundCounter, "slow down"));
                continue;
            }

            switch (in.type()) {
                case CHAT -> handleChat(in);
                case PRIVATE -> handlePrivate(in);
                case PING -> send(Message.control(MessageType.PONG, ++outboundCounter, ""));
                case PONG -> { /* liveness confirmed, nothing to do */ }
                case ROSTER -> sendRoster();
                case LEAVE -> {
                    running = false;
                    return;
                }
                default -> send(Message.error(++outboundCounter,
                        "unexpected message type " + in.type()));
            }
        }
    }

    private void handleChat(Message in) {
        String body = in.body().trim();
        if (body.isEmpty()) {
            return;
        }
        if (body.startsWith("/")) {
            handleCommand(body);
            return;
        }

        // Sender is overwritten, never trusted from the wire.
        Message out = new Message(MessageType.CHAT, 0, in.timestampMillis(),
                username, room, "", body);

        for (ClientHandler peer : registry.peersIn(room, username)) {
            peer.deliver(out);
        }
        deliver(out); // echo so the sender sees their own line in order
    }

    private void handlePrivate(Message in) {
        String target = in.target().trim();
        ClientHandler peer = registry.handlerFor(target);
        if (peer == null || !peer.isRunning()) {
            send(Message.error(++outboundCounter, "no such user: " + target));
            return;
        }
        Message out = new Message(MessageType.PRIVATE, 0, in.timestampMillis(),
                username, room, target, in.body());
        peer.deliver(out);
        deliver(out);
    }

    private void handleCommand(String line) {
        String[] parts = line.split("\\s+", 2);
        String cmd = parts[0].toLowerCase();
        String arg = parts.length > 1 ? parts[1].trim() : "";

        switch (cmd) {
            case "/who" -> sendRoster();
            case "/rooms" -> send(new Message(MessageType.ROSTER, 0,
                    System.currentTimeMillis(), "server", room, "",
                    String.join(",", registry.roomNames())));
            case "/join" -> {
                if (arg.isEmpty() || arg.length() > Protocol.MAX_ROOM_BYTES) {
                    send(Message.error(++outboundCounter, "usage: /join <room>"));
                    return;
                }
                announce(username + " left " + room);
                String previous = room;
                registry.move(username, previous, arg);
                room = arg;
                announce(username + " joined " + room);
                sendRoster();
                Log.info("%s moved %s -> %s", username, previous, room);
            }
            case "/msg" -> {
                String[] pm = arg.split("\\s+", 2);
                if (pm.length < 2) {
                    send(Message.error(++outboundCounter, "usage: /msg <user> <text>"));
                    return;
                }
                handlePrivate(Message.priv(0, username, room, pm[0], pm[1]));
            }
            case "/quit" -> running = false;
            default -> send(Message.error(++outboundCounter, "unknown command " + cmd));
        }
    }

    // ---- Outbound --------------------------------------------------------

    /** Called from another client's thread. Failure here must not kill that thread. */
    void deliver(Message message) {
        if (!running) {
            return;
        }
        try {
            send(message);
        } catch (Exception e) {
            Log.warn("delivery to %s failed, closing: %s", describe(), e.getMessage());
            running = false;
            closeQuietly();
        }
    }

    private void send(Message message) {
        try {
            channel.send(message);
        } catch (IOException | GeneralSecurityException e) {
            throw new RuntimeException("send failed", e);
        }
    }

    private void sendRoster() {
        List<String> members = registry.membersOf(room);
        send(new Message(MessageType.ROSTER, 0, System.currentTimeMillis(),
                "server", room, "", String.join(",", members)));
    }

    private void announce(String text) {
        Message note = new Message(MessageType.PRESENCE, 0, System.currentTimeMillis(),
                "server", room, "", text);
        for (ClientHandler peer : registry.peersIn(room, username)) {
            peer.deliver(note);
        }
    }

    private void reject(String reason) {
        try {
            channel.send(Message.error(0, reason));
        } catch (Exception ignored) {
            // going away regardless
        }
        Log.warn("rejected %s: %s", socket.getRemoteSocketAddress(), reason);
    }

    // ---- Teardown --------------------------------------------------------

    private void shutdown() {
        running = false;
        if (!username.isEmpty()) {
            announce(username + " left " + room);
            registry.unregister(username, room);
            Log.info("%s left. %s", username, registry.summary());
        }
        closeQuietly();
    }

    private void closeQuietly() {
        if (channel != null) {
            channel.close();
        } else {
            try {
                socket.close();
            } catch (IOException ignored) {
                // closing anyway
            }
        }
    }

    public boolean isRunning() {
        return running;
    }

    public String username() {
        return username;
    }

    public String room() {
        return room;
    }

    private String describe() {
        return username.isEmpty()
                ? String.valueOf(socket.getRemoteSocketAddress())
                : username + "@" + socket.getRemoteSocketAddress();
    }
}
