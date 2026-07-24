package com.securechat.server;

import com.securechat.protocol.Protocol;
import com.securechat.util.Log;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.MulticastSocket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

/**
 * UDP side of the project: LAN discovery and presence.
 *
 * <p>Two things run here, both on UDP because both are the shape UDP suits:
 *
 * <ul>
 *   <li><b>A multicast beacon.</b> Every few seconds the server announces
 *       itself to {@link Protocol#DISCOVERY_GROUP} so a client can find it
 *       without being configured with an address. A lost beacon costs nothing;
 *       the next one arrives shortly. Doing this over TCP would need a
 *       connection to a server whose address is the thing being discovered.</li>
 *   <li><b>A unicast probe responder.</b> A client that already knows or
 *       guesses the address can send {@code WHERE} and get an immediate
 *       {@code HERE} rather than waiting up to a full beacon interval.</li>
 * </ul>
 *
 * <p>The beacon carries no secrets: hostname, TCP port, user count, room
 * count. It is explicitly unauthenticated, and a client that acts on it still
 * performs the full authenticated handshake over TCP. Discovery tells you
 * where to knock; it does not tell you whom you are talking to.
 *
 * <p>Beacon payload:
 * <pre>SCHT|2|&lt;tcpPort&gt;|&lt;hostname&gt;|&lt;users&gt;|&lt;rooms&gt;</pre>
 */
public final class PresenceBeacon {

    private static final String PROBE = "WHERE";
    private static final String RESPONSE_PREFIX = "HERE|";
    private static final int MAX_DATAGRAM = 512;

    private final int udpPort;
    private final int advertisedTcpPort;
    private final RoomRegistry registry;

    private volatile boolean running;
    private Thread announceThread;
    private Thread listenThread;
    private MulticastSocket multicast;
    private DatagramSocket unicast;

    public PresenceBeacon(int udpPort, int advertisedTcpPort, RoomRegistry registry) {
        this.udpPort = udpPort;
        this.advertisedTcpPort = advertisedTcpPort;
        this.registry = registry;
    }

    public void start() {
        running = true;

        announceThread = new Thread(this::announceLoop, "beacon-announce");
        announceThread.setDaemon(true);
        announceThread.start();

        listenThread = new Thread(this::probeLoop, "beacon-listen");
        listenThread.setDaemon(true);
        listenThread.start();

        Log.info("presence beacon on UDP %d, group %s", udpPort, Protocol.DISCOVERY_GROUP);
    }

    // ---- Multicast announcement -----------------------------------------

    private void announceLoop() {
        try {
            multicast = new MulticastSocket();
            multicast.setTimeToLive(1); // stay on the local segment
            InetAddress group = InetAddress.getByName(Protocol.DISCOVERY_GROUP);

            while (running) {
                byte[] payload = beaconPayload().getBytes(StandardCharsets.UTF_8);
                DatagramPacket packet =
                        new DatagramPacket(payload, payload.length, group, udpPort);
                try {
                    multicast.send(packet);
                    Log.debug("beacon sent, %d bytes", payload.length);
                } catch (IOException e) {
                    // A dropped beacon is not an error worth escalating; the
                    // next one is a few seconds away.
                    Log.debug("beacon send failed: %s", e.getMessage());
                }
                Thread.sleep(Protocol.BEACON_INTERVAL_SECONDS * 1000L);
            }
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
        } catch (IOException e) {
            if (running) {
                Log.warn("beacon announce loop stopped: %s", e.getMessage());
            }
        } finally {
            if (multicast != null) {
                multicast.close();
            }
        }
    }

    // ---- Unicast probe responder ----------------------------------------

    private void probeLoop() {
        try {
            unicast = new DatagramSocket(udpPort);
            unicast.setSoTimeout(1000); // wake up regularly to check `running`
            byte[] buffer = new byte[MAX_DATAGRAM];

            while (running) {
                DatagramPacket request = new DatagramPacket(buffer, buffer.length);
                try {
                    unicast.receive(request);
                } catch (SocketTimeoutException ste) {
                    continue;
                }

                String text = new String(request.getData(), request.getOffset(),
                        Math.min(request.getLength(), 64), StandardCharsets.UTF_8).trim();

                if (!PROBE.equalsIgnoreCase(text)) {
                    Log.debug("ignoring UDP payload from %s", request.getAddress());
                    continue;
                }

                byte[] reply = (RESPONSE_PREFIX + beaconPayload())
                        .getBytes(StandardCharsets.UTF_8);
                unicast.send(new DatagramPacket(reply, reply.length,
                        request.getAddress(), request.getPort()));
                Log.debug("probe answered for %s", request.getAddress());
            }
        } catch (IOException e) {
            if (running) {
                Log.warn("beacon probe loop stopped: %s", e.getMessage());
            }
        } finally {
            if (unicast != null) {
                unicast.close();
            }
        }
    }

    private String beaconPayload() {
        String host;
        try {
            host = InetAddress.getLocalHost().getHostName();
        } catch (IOException e) {
            host = "unknown";
        }
        return String.join("|",
                "SCHT",
                String.valueOf(Protocol.VERSION),
                String.valueOf(advertisedTcpPort),
                host,
                String.valueOf(registry.userCount()),
                String.valueOf(registry.roomCount()));
    }

    public void stop() {
        running = false;
        if (multicast != null) {
            multicast.close();
        }
        if (unicast != null) {
            unicast.close();
        }
        if (announceThread != null) {
            announceThread.interrupt();
        }
        if (listenThread != null) {
            listenThread.interrupt();
        }
        Log.info("presence beacon stopped");
    }
}
