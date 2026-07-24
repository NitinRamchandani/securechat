package com.securechat.protocol;

/**
 * Frame types carried over the encrypted channel.
 *
 * <p>The wire value is a single byte and is deliberately explicit rather than
 * derived from {@link Enum#ordinal()}, so that reordering the constants cannot
 * silently change the protocol.
 */
public enum MessageType {

    /** Client to server: request to join, carries username and room. */
    JOIN((byte) 0x01),

    /** Server to client: join accepted, carries assigned session id. */
    JOIN_ACK((byte) 0x02),

    /** Client to server, then fanned out: a chat line for the room. */
    CHAT((byte) 0x10),

    /** Client to server: a chat line addressed to one recipient. */
    PRIVATE((byte) 0x11),

    /** Server to client: roster snapshot for the current room. */
    ROSTER((byte) 0x20),

    /** Server to client: a peer joined or left. */
    PRESENCE((byte) 0x21),

    /** Either direction: liveness probe, empty body. */
    PING((byte) 0x30),

    /** Either direction: response to PING. */
    PONG((byte) 0x31),

    /** Client to server: graceful disconnect. */
    LEAVE((byte) 0x40),

    /** Server to client: request refused, body carries the reason. */
    ERROR((byte) 0x7F);

    private final byte wire;

    MessageType(byte wire) {
        this.wire = wire;
    }

    public byte wire() {
        return wire;
    }

    /**
     * @throws ProtocolException if the byte does not map to a known type
     */
    public static MessageType fromWire(byte b) throws ProtocolException {
        for (MessageType t : values()) {
            if (t.wire == b) {
                return t;
            }
        }
        throw new ProtocolException(String.format("unknown message type 0x%02X", b));
    }
}
