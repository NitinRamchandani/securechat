package com.securechat.protocol;

/**
 * Wire protocol constants shared by client and server.
 *
 * <p>Both endpoints validate every field against these limits before
 * allocating anything. A length prefix arriving from a socket is attacker
 * controlled, so it is bounds checked before it is used to size a buffer.
 */
public final class Protocol {

    private Protocol() {
    }

    /** Protocol magic, guards against a client speaking to the wrong service. */
    public static final int MAGIC = 0x53_43_48_54; // "SCHT"

    /** Wire format version. Incremented on any breaking frame change. */
    public static final byte VERSION = 2;

    /** Default TCP port for the chat stream. */
    public static final int DEFAULT_TCP_PORT = 5555;

    /** Default UDP port for presence beacons and LAN discovery. */
    public static final int DEFAULT_UDP_PORT = 5556;

    /** Multicast group used for LAN server discovery. */
    public static final String DISCOVERY_GROUP = "239.255.42.99";

    /** Hard ceiling on a single frame. Anything larger is a protocol error. */
    public static final int MAX_FRAME_BYTES = 1 << 20; // 1 MiB

    /** Hard ceiling on decrypted plaintext body length. */
    public static final int MAX_BODY_BYTES = 64 * 1024;

    /** Maximum length of a username, in UTF-8 bytes. */
    public static final int MAX_USERNAME_BYTES = 32;

    /** Maximum length of a room name, in UTF-8 bytes. */
    public static final int MAX_ROOM_BYTES = 48;

    /** Seconds of silence after which the server drops a connection. */
    public static final int READ_TIMEOUT_SECONDS = 120;

    /** Interval at which an idle client sends a keepalive. */
    public static final int KEEPALIVE_SECONDS = 45;

    /** Interval at which the server emits a UDP presence beacon. */
    public static final int BEACON_INTERVAL_SECONDS = 5;

    /** Maximum concurrent connections the server will accept. */
    public static final int MAX_CLIENTS = 256;

    /** Messages a single client may send per second before throttling. */
    public static final int RATE_LIMIT_PER_SECOND = 10;

    /** Window, in messages, within which a replayed sequence number is rejected. */
    public static final int REPLAY_WINDOW = 512;
}
