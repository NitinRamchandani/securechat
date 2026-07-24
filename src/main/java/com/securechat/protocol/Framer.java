package com.securechat.protocol;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * Length-prefixed framing over a TCP stream.
 *
 * <p>TCP is a byte stream with no message boundaries. A single {@code write}
 * of 400 bytes can arrive as one read of 400, or as reads of 120 and 280, or
 * be coalesced with the next message. Everything above this class assumes
 * discrete messages, so the boundaries have to be reintroduced here.
 *
 * <p>Frame layout:
 *
 * <pre>
 *   int   magic       Protocol.MAGIC
 *   byte  version     Protocol.VERSION
 *   int   length      payload byte count
 *   bytes payload     ciphertext
 * </pre>
 *
 * <p>The length field arrives from the network and is therefore hostile. It is
 * validated against {@link Protocol#MAX_FRAME_BYTES} before it is used to
 * allocate anything, which is what prevents a four-byte write of
 * {@code 0x7FFFFFFF} from becoming a 2 GB allocation.
 */
public final class Framer {

    private final DataInputStream in;
    private final DataOutputStream out;

    public Framer(InputStream in, OutputStream out) {
        this.in = new DataInputStream(in);
        this.out = new DataOutputStream(out);
    }

    /** Writes one frame and flushes. Synchronized so two threads cannot interleave. */
    public synchronized void writeFrame(byte[] payload) throws IOException {
        if (payload.length > Protocol.MAX_FRAME_BYTES) {
            throw new ProtocolException("outbound frame " + payload.length
                    + " exceeds " + Protocol.MAX_FRAME_BYTES);
        }
        out.writeInt(Protocol.MAGIC);
        out.writeByte(Protocol.VERSION);
        out.writeInt(payload.length);
        out.write(payload);
        out.flush();
    }

    /**
     * Reads exactly one frame, blocking until it is complete.
     *
     * @return the payload, never null
     * @throws EOFException     if the peer closed cleanly between frames
     * @throws ProtocolException if the header is malformed or the length is absurd
     */
    public byte[] readFrame() throws IOException {
        int magic;
        try {
            magic = in.readInt();
        } catch (EOFException eof) {
            throw eof; // clean close, caller distinguishes this from a fault
        }

        if (magic != Protocol.MAGIC) {
            throw new ProtocolException(
                    String.format("bad magic 0x%08X, peer is not speaking this protocol", magic));
        }

        byte version = in.readByte();
        if (version != Protocol.VERSION) {
            throw new ProtocolException("protocol version " + version
                    + ", this build speaks " + Protocol.VERSION);
        }

        int length = in.readInt();
        if (length < 0 || length > Protocol.MAX_FRAME_BYTES) {
            throw new ProtocolException("declared frame length " + length
                    + " out of range 0.." + Protocol.MAX_FRAME_BYTES);
        }

        byte[] payload = new byte[length];
        in.readFully(payload); // throws EOFException on a truncated frame
        return payload;
    }

    public void close() {
        try {
            out.flush();
        } catch (IOException ignored) {
            // closing anyway
        }
        try {
            in.close();
        } catch (IOException ignored) {
            // closing anyway
        }
        try {
            out.close();
        } catch (IOException ignored) {
            // closing anyway
        }
    }
}
