package com.securechat.client;

import com.securechat.protocol.Protocol;
import com.securechat.util.Log;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Finds chat servers on the local network by listening for UDP beacons.
 *
 * <p>Joins the multicast group and collects announcements for a bounded
 * window. No reply is sent and nothing is trusted: the result is an address to
 * attempt a TCP handshake against, and that handshake is what establishes who
 * the peer actually is. A hostile host on the LAN can announce itself here,
 * and the signature check in {@code SecureChannel} is what catches it.
 */
public final class DiscoveryClient {

    /** One discovered server. */
    public record Server(String address, int tcpPort, String hostname, int users, int rooms) {
        @Override
        public String toString() {
            return String.format("%s (%s:%d) %d user(s), %d room(s)",
                    hostname, address, tcpPort, users, rooms);
        }
    }

    private DiscoveryClient() {
    }

    /**
     * Listens for the given number of milliseconds and returns everything heard.
     *
     * @return discovered servers, deduplicated by address and port, in the
     *         order first heard
     */
    public static List<Server> discover(int timeoutMillis) {
        Map<String, Server> found = new LinkedHashMap<>();
        long deadline = System.currentTimeMillis() + timeoutMillis;

        try (MulticastSocket socket = new MulticastSocket(Protocol.DEFAULT_UDP_PORT)) {
            socket.setReuseAddress(true);
            socket.setSoTimeout(500);

            InetAddress group = InetAddress.getByName(Protocol.DISCOVERY_GROUP);
            InetSocketAddress groupAddress =
                    new InetSocketAddress(group, Protocol.DEFAULT_UDP_PORT);
            NetworkInterface iface = defaultInterface();
            socket.joinGroup(groupAddress, iface);

            byte[] buffer = new byte[512];
            while (System.currentTimeMillis() < deadline) {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(packet);
                } catch (SocketTimeoutException ste) {
                    continue;
                }

                Server server = parse(packet);
                if (server != null) {
                    found.putIfAbsent(server.address() + ":" + server.tcpPort(), server);
                }
            }

            socket.leaveGroup(groupAddress, iface);
        } catch (IOException e) {
            Log.warn("discovery failed: %s", e.getMessage());
        }

        return new ArrayList<>(found.values());
    }

    /** Convenience wrapper returning the first server heard, or null. */
    public static Server findFirst(int timeoutMillis) {
        List<Server> all = discover(timeoutMillis);
        return all.isEmpty() ? null : all.get(0);
    }

    private static Server parse(DatagramPacket packet) {
        String text = new String(packet.getData(), packet.getOffset(),
                packet.getLength(), StandardCharsets.UTF_8).trim();

        if (text.startsWith("HERE|")) {
            text = text.substring(5);
        }

        String[] parts = text.split("\\|");
        if (parts.length < 6 || !"SCHT".equals(parts[0])) {
            Log.debug("ignoring foreign datagram from %s", packet.getAddress());
            return null;
        }

        try {
            int version = Integer.parseInt(parts[1]);
            if (version != Protocol.VERSION) {
                Log.debug("server at %s speaks version %d, skipping",
                        packet.getAddress(), version);
                return null;
            }
            return new Server(
                    packet.getAddress().getHostAddress(),
                    Integer.parseInt(parts[2]),
                    parts[3],
                    Integer.parseInt(parts[4]),
                    Integer.parseInt(parts[5]));
        } catch (NumberFormatException nfe) {
            Log.debug("malformed beacon from %s", packet.getAddress());
            return null;
        }
    }

    private static NetworkInterface defaultInterface() throws IOException {
        for (NetworkInterface ni : java.util.Collections.list(
                NetworkInterface.getNetworkInterfaces())) {
            if (ni.isUp() && ni.supportsMulticast() && !ni.isLoopback()) {
                return ni;
            }
        }
        return NetworkInterface.getByInetAddress(InetAddress.getLoopbackAddress());
    }

    public static void main(String[] args) {
        int seconds = args.length > 0 ? Integer.parseInt(args[0]) : 6;
        System.out.printf("Listening for beacons on %s:%d for %ds ...%n",
                Protocol.DISCOVERY_GROUP, Protocol.DEFAULT_UDP_PORT, seconds);

        List<Server> servers = discover(seconds * 1000);
        if (servers.isEmpty()) {
            System.out.println("Nothing heard. Check that the server is running with the "
                    + "beacon enabled and that both hosts are on the same segment.");
            return;
        }
        servers.forEach(s -> System.out.println("  " + s));
    }
}
