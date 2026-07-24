package com.securechat.protocol;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * A single application-level message.
 *
 * <p>Instances are immutable. The plaintext layout is:
 *
 * <pre>
 *   byte    type
 *   long    sequence          monotonic per sender, anti-replay
 *   long    timestampMillis   sender clock, advisory only
 *   ushort  senderLen,  bytes sender     (UTF-8)
 *   ushort  roomLen,    bytes room       (UTF-8)
 *   ushort  targetLen,  bytes target     (UTF-8, empty unless PRIVATE)
 *   int     bodyLen,    bytes body       (UTF-8)
 * </pre>
 *
 * <p>This blob is what gets encrypted. The ciphertext is then wrapped in a
 * length-prefixed frame by {@link Framer}.
 */
public final class Message {

    private final MessageType type;
    private final long sequence;
    private final long timestampMillis;
    private final String sender;
    private final String room;
    private final String target;
    private final String body;

    public Message(MessageType type, long sequence, long timestampMillis,
                   String sender, String room, String target, String body) {
        this.type = Objects.requireNonNull(type, "type");
        this.sequence = sequence;
        this.timestampMillis = timestampMillis;
        this.sender = sender == null ? "" : sender;
        this.room = room == null ? "" : room;
        this.target = target == null ? "" : target;
        this.body = body == null ? "" : body;
    }

    // ---- Factory helpers -------------------------------------------------

    public static Message join(long seq, String user, String room) {
        return new Message(MessageType.JOIN, seq, System.currentTimeMillis(),
                user, room, "", "");
    }

    public static Message chat(long seq, String user, String room, String body) {
        return new Message(MessageType.CHAT, seq, System.currentTimeMillis(),
                user, room, "", body);
    }

    public static Message priv(long seq, String user, String room, String target, String body) {
        return new Message(MessageType.PRIVATE, seq, System.currentTimeMillis(),
                user, room, target, body);
    }

    public static Message control(MessageType type, long seq, String body) {
        return new Message(type, seq, System.currentTimeMillis(), "", "", "", body);
    }

    public static Message error(long seq, String reason) {
        return new Message(MessageType.ERROR, seq, System.currentTimeMillis(),
                "", "", "", reason);
    }

    // ---- Accessors -------------------------------------------------------

    public MessageType type() {
        return type;
    }

    public long sequence() {
        return sequence;
    }

    public long timestampMillis() {
        return timestampMillis;
    }

    public String sender() {
        return sender;
    }

    public String room() {
        return room;
    }

    public String target() {
        return target;
    }

    public String body() {
        return body;
    }

    /** Returns a copy with the sender field overwritten by the server. */
    public Message withSender(String authenticatedSender) {
        return new Message(type, sequence, timestampMillis,
                authenticatedSender, room, target, body);
    }

    // ---- Serialization ---------------------------------------------------

    public byte[] toBytes() throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(128);
        try (DataOutputStream out = new DataOutputStream(buf)) {
            out.writeByte(type.wire());
            out.writeLong(sequence);
            out.writeLong(timestampMillis);
            writeShortString(out, sender, Protocol.MAX_USERNAME_BYTES, "sender");
            writeShortString(out, room, Protocol.MAX_ROOM_BYTES, "room");
            writeShortString(out, target, Protocol.MAX_USERNAME_BYTES, "target");

            byte[] bodyBytes = body.getBytes(StandardCharsets.UTF_8);
            if (bodyBytes.length > Protocol.MAX_BODY_BYTES) {
                throw new ProtocolException("body exceeds " + Protocol.MAX_BODY_BYTES + " bytes");
            }
            out.writeInt(bodyBytes.length);
            out.write(bodyBytes);
        }
        return buf.toByteArray();
    }

    public static Message fromBytes(byte[] data) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            MessageType type = MessageType.fromWire(in.readByte());
            long seq = in.readLong();
            long ts = in.readLong();
            String sender = readShortString(in, Protocol.MAX_USERNAME_BYTES, "sender");
            String room = readShortString(in, Protocol.MAX_ROOM_BYTES, "room");
            String target = readShortString(in, Protocol.MAX_USERNAME_BYTES, "target");

            int bodyLen = in.readInt();
            if (bodyLen < 0 || bodyLen > Protocol.MAX_BODY_BYTES) {
                throw new ProtocolException("declared body length out of range: " + bodyLen);
            }
            byte[] bodyBytes = new byte[bodyLen];
            in.readFully(bodyBytes);

            return new Message(type, seq, ts, sender, room, target,
                    new String(bodyBytes, StandardCharsets.UTF_8));
        }
    }

    private static void writeShortString(DataOutputStream out, String value,
                                         int maxBytes, String field) throws IOException {
        byte[] raw = value.getBytes(StandardCharsets.UTF_8);
        if (raw.length > maxBytes) {
            throw new ProtocolException(field + " exceeds " + maxBytes + " bytes");
        }
        out.writeShort(raw.length);
        out.write(raw);
    }

    private static String readShortString(DataInputStream in, int maxBytes,
                                          String field) throws IOException {
        int len = in.readUnsignedShort();
        if (len > maxBytes) {
            throw new ProtocolException(field + " declared " + len + " bytes, max " + maxBytes);
        }
        byte[] raw = new byte[len];
        in.readFully(raw);
        return new String(raw, StandardCharsets.UTF_8);
    }

    @Override
    public String toString() {
        String preview = body.length() > 40 ? body.substring(0, 40) + "..." : body;
        return "Message{" + type + " seq=" + sequence
                + " from=" + sender + " room=" + room
                + (target.isEmpty() ? "" : " to=" + target)
                + " body='" + preview + "'}";
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof Message)) {
            return false;
        }
        Message m = (Message) o;
        return sequence == m.sequence
                && timestampMillis == m.timestampMillis
                && type == m.type
                && sender.equals(m.sender)
                && room.equals(m.room)
                && target.equals(m.target)
                && body.equals(m.body);
    }

    @Override
    public int hashCode() {
        return Objects.hash(type, sequence, timestampMillis, sender, room, target, body);
    }
}
