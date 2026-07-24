package com.securechat.crypto;

import com.securechat.protocol.Framer;
import com.securechat.protocol.Message;
import com.securechat.protocol.Protocol;
import com.securechat.protocol.ProtocolException;

import javax.crypto.SecretKey;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicLong;

/**
 * An authenticated, encrypted message channel over one TCP socket.
 *
 * <h2>Handshake</h2>
 *
 * <pre>
 *   client                                        server
 *     |-- HELLO: version, clientPubKey ------------->|
 *     |                                              |  generate session key K
 *     |<-- SERVER_HELLO: serverPubKey,               |
 *     |    RSA-OAEP(clientPubKey, K),                |
 *     |    nonce, Sign(serverPriv, transcript) ------|
 *     |                                              |
 *     |  verify signature over transcript            |
 *     |  unwrap K with clientPriv                    |
 *     |                                              |
 *     |-- FINISHED: AES-GCM(K, nonce) -------------->|
 *     |                            verify -> channel established
 * </pre>
 *
 * <p>The server's signature covers the whole transcript, both public keys and
 * the wrapped key, so a man in the middle cannot substitute its own key
 * without invalidating the signature. The client's FINISHED record proves it
 * actually recovered the session key, which stops an attacker who replayed a
 * captured SERVER_HELLO from getting a working channel.
 *
 * <h2>Record layer</h2>
 *
 * <p>Each record is AES-256-GCM with a fresh random IV. The 8-byte sequence
 * number is passed as additional authenticated data, so records cannot be
 * reordered or replayed without the tag failing. A sliding window rejects a
 * sequence number that has already been seen.
 *
 * <h2>What this does not do</h2>
 *
 * <p>Transport encryption only. The server decrypts every message to route it,
 * so this is not end to end. It also has no forward secrecy: an RSA private
 * key recovered later decrypts any recorded session. Both limitations are
 * discussed in {@code docs/threat-model.md} along with what an ECDHE
 * handshake would change.
 */
public final class SecureChannel implements AutoCloseable {

    private static final byte HS_HELLO = 0x01;
    private static final byte HS_SERVER_HELLO = 0x02;
    private static final byte HS_FINISHED = 0x03;
    private static final int NONCE_BYTES = 32;

    private final Socket socket;
    private final Framer framer;
    private final KeyPair localKeys;

    private SecretKey sessionKey;
    private PublicKey peerKey;
    private String peerFingerprint = "";
    private final AtomicLong outboundSeq = new AtomicLong(0);
    private final ReplayWindow inbound = new ReplayWindow(Protocol.REPLAY_WINDOW);

    public SecureChannel(Socket socket, KeyPair localKeys) throws IOException {
        this.socket = socket;
        this.localKeys = localKeys;
        this.framer = new Framer(socket.getInputStream(), socket.getOutputStream());
        socket.setTcpNoDelay(true); // chat lines are small, Nagle adds latency
        socket.setSoTimeout(Protocol.READ_TIMEOUT_SECONDS * 1000);
    }

    // ---- Handshake, client side -----------------------------------------

    public void handshakeAsClient() throws IOException, GeneralSecurityException {
        byte[] clientPub = CryptoUtils.encodePublicKey(localKeys.getPublic());

        ByteArrayOutputStream hello = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(hello)) {
            out.writeByte(HS_HELLO);
            out.writeByte(Protocol.VERSION);
            out.writeInt(clientPub.length);
            out.write(clientPub);
        }
        byte[] helloBytes = hello.toByteArray();
        framer.writeFrame(helloBytes);

        byte[] serverHello = framer.readFrame();
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(serverHello));
        if (in.readByte() != HS_SERVER_HELLO) {
            throw new ProtocolException("expected SERVER_HELLO");
        }

        byte[] serverPub = readSized(in, 4096, "server public key");
        byte[] wrapped = readSized(in, 4096, "wrapped session key");
        byte[] nonce = readSized(in, 256, "nonce");
        byte[] signature = readSized(in, 1024, "signature");

        this.peerKey = CryptoUtils.decodePublicKey(serverPub);
        this.peerFingerprint = CryptoUtils.fingerprint(peerKey);

        byte[] transcript = transcript(helloBytes, serverPub, wrapped, nonce);
        if (!CryptoUtils.verify(peerKey, transcript, signature)) {
            throw new ProtocolException(
                    "server signature invalid, possible interception. fingerprint "
                            + peerFingerprint);
        }

        this.sessionKey = CryptoUtils.unwrapKey(localKeys.getPrivate(), wrapped);

        // Prove key recovery by sealing the server's nonce.
        byte[] proof = CryptoUtils.encrypt(sessionKey, nonce, new byte[]{HS_FINISHED});
        ByteArrayOutputStream fin = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(fin)) {
            out.writeByte(HS_FINISHED);
            out.writeInt(proof.length);
            out.write(proof);
        }
        framer.writeFrame(fin.toByteArray());
    }

    // ---- Handshake, server side -----------------------------------------

    public void handshakeAsServer() throws IOException, GeneralSecurityException {
        byte[] helloBytes = framer.readFrame();
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(helloBytes));
        if (in.readByte() != HS_HELLO) {
            throw new ProtocolException("expected HELLO");
        }
        byte version = in.readByte();
        if (version != Protocol.VERSION) {
            throw new ProtocolException("client speaks version " + version);
        }
        byte[] clientPub = readSized(in, 4096, "client public key");

        this.peerKey = CryptoUtils.decodePublicKey(clientPub);
        this.peerFingerprint = CryptoUtils.fingerprint(peerKey);

        this.sessionKey = CryptoUtils.generateSessionKey();
        byte[] wrapped = CryptoUtils.wrapKey(peerKey, sessionKey);
        byte[] nonce = CryptoUtils.randomBytes(NONCE_BYTES);
        byte[] serverPub = CryptoUtils.encodePublicKey(localKeys.getPublic());

        byte[] transcript = transcript(helloBytes, serverPub, wrapped, nonce);
        byte[] signature = CryptoUtils.sign(localKeys.getPrivate(), transcript);

        ByteArrayOutputStream reply = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(reply)) {
            out.writeByte(HS_SERVER_HELLO);
            writeSized(out, serverPub);
            writeSized(out, wrapped);
            writeSized(out, nonce);
            writeSized(out, signature);
        }
        framer.writeFrame(reply.toByteArray());

        byte[] finished = framer.readFrame();
        DataInputStream fin = new DataInputStream(new ByteArrayInputStream(finished));
        if (fin.readByte() != HS_FINISHED) {
            throw new ProtocolException("expected FINISHED");
        }
        byte[] proof = readSized(fin, 4096, "finished proof");
        byte[] recovered = CryptoUtils.decrypt(sessionKey, proof, new byte[]{HS_FINISHED});
        if (!CryptoUtils.constantTimeEquals(recovered, nonce)) {
            throw new ProtocolException("client failed to prove session key recovery");
        }
    }

    // ---- Record layer ----------------------------------------------------

    public void send(Message message) throws IOException, GeneralSecurityException {
        requireEstablished();
        long seq = outboundSeq.incrementAndGet();
        Message stamped = new Message(message.type(), seq, message.timestampMillis(),
                message.sender(), message.room(), message.target(), message.body());

        byte[] plaintext = stamped.toBytes();
        byte[] aad = ByteBuffer.allocate(8).putLong(seq).array();
        byte[] record = CryptoUtils.encrypt(sessionKey, plaintext, aad);

        ByteBuffer framed = ByteBuffer.allocate(8 + record.length);
        framed.putLong(seq);
        framed.put(record);
        framer.writeFrame(framed.array());
    }

    public Message receive() throws IOException, GeneralSecurityException {
        requireEstablished();
        byte[] frame = framer.readFrame();
        if (frame.length < 8) {
            throw new ProtocolException("record missing sequence prefix");
        }

        ByteBuffer buf = ByteBuffer.wrap(frame);
        long seq = buf.getLong();
        byte[] record = new byte[frame.length - 8];
        buf.get(record);

        if (!inbound.accept(seq)) {
            throw new ProtocolException("replayed or out-of-window sequence " + seq);
        }

        byte[] aad = ByteBuffer.allocate(8).putLong(seq).array();
        byte[] plaintext = CryptoUtils.decrypt(sessionKey, record, aad);
        return Message.fromBytes(plaintext);
    }

    // ---- Accessors -------------------------------------------------------

    public boolean isEstablished() {
        return sessionKey != null;
    }

    public String peerFingerprint() {
        return peerFingerprint;
    }

    public PublicKey peerKey() {
        return peerKey;
    }

    public Socket socket() {
        return socket;
    }

    // ---- Internals -------------------------------------------------------

    private void requireEstablished() throws ProtocolException {
        if (sessionKey == null) {
            throw new ProtocolException("channel not established, run the handshake first");
        }
    }

    private static byte[] transcript(byte[] hello, byte[] serverPub,
                                     byte[] wrapped, byte[] nonce) {
        ByteBuffer buf = ByteBuffer.allocate(
                hello.length + serverPub.length + wrapped.length + nonce.length);
        buf.put(hello).put(serverPub).put(wrapped).put(nonce);
        return buf.array();
    }

    private static void writeSized(DataOutputStream out, byte[] data) throws IOException {
        out.writeInt(data.length);
        out.write(data);
    }

    private static byte[] readSized(DataInputStream in, int max, String field) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > max) {
            throw new ProtocolException(field + " declared " + len + " bytes, max " + max);
        }
        byte[] data = new byte[len];
        in.readFully(data);
        return data;
    }

    @Override
    public void close() {
        framer.close();
        try {
            socket.close();
        } catch (IOException ignored) {
            // closing anyway
        }
    }

    /**
     * Sliding window over received sequence numbers.
     *
     * <p>Accepts anything above the high-water mark, rejects anything already
     * seen, and rejects anything older than the window. Sized at
     * {@link Protocol#REPLAY_WINDOW} so a few reordered records under load are
     * tolerated while a replay from a captured session is not.
     */
    static final class ReplayWindow {
        private final int size;
        private final boolean[] seen;
        private long highest = 0;

        ReplayWindow(int size) {
            this.size = size;
            this.seen = new boolean[size];
        }

        synchronized boolean accept(long seq) {
            if (seq <= 0) {
                return false;
            }
            if (seq > highest) {
                long advance = seq - highest;
                if (advance >= size) {
                    Arrays.fill(seen, false);
                } else {
                    for (long s = highest + 1; s <= seq; s++) {
                        seen[(int) (s % size)] = false;
                    }
                }
                highest = seq;
                seen[(int) (seq % size)] = true;
                return true;
            }
            if (highest - seq >= size) {
                return false; // too old to judge, treat as replay
            }
            int slot = (int) (seq % size);
            if (seen[slot]) {
                return false;
            }
            seen[slot] = true;
            return true;
        }
    }
}
