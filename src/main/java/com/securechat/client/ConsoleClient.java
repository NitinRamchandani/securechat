package com.securechat.client;

import com.securechat.protocol.Message;
import com.securechat.protocol.Protocol;
import com.securechat.util.Log;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;

/**
 * Terminal front end for {@link ChatClient}.
 *
 * <pre>
 *   java -cp build/classes com.securechat.client.ConsoleClient --user alice
 *   java -cp build/classes com.securechat.client.ConsoleClient \
 *        --host 10.10.10.5 --port 5555 --user bob --room dev
 *   java -cp build/classes com.securechat.client.ConsoleClient --discover
 * </pre>
 *
 * <p>Commands typed at the prompt are forwarded to the server verbatim, so
 * {@code /who}, {@code /join}, {@code /msg}, and {@code /quit} are handled
 * server side. Only {@code /fp} is local, because the fingerprint the client
 * should compare is the one it computed itself, not one the server sends.
 */
public final class ConsoleClient implements ChatClient.Listener {

    private static final DateTimeFormatter CLOCK =
            DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault());

    private ChatClient client;
    private volatile boolean alive = true;

    // ---- Listener --------------------------------------------------------

    @Override
    public void onConnected(String serverFingerprint) {
        System.out.println();
        System.out.println("  Connected. Channel is AES-256-GCM.");
        System.out.println("  Server key fingerprint:");
        System.out.println("    " + serverFingerprint);
        System.out.println("  Compare this with the server operator before trusting the session.");
        System.out.println("  Type /help for commands.");
        System.out.println();
    }

    @Override
    public void onMessage(Message message) {
        String time = CLOCK.format(Instant.ofEpochMilli(
                message.timestampMillis() > 0 ? message.timestampMillis() : System.currentTimeMillis()));

        switch (message.type()) {
            case CHAT -> print("%s <%s> %s", time, message.sender(), message.body());
            case PRIVATE -> print("%s [pm %s -> %s] %s", time,
                    message.sender(), message.target(), message.body());
            case PRESENCE -> print("%s -- %s", time, message.body());
            case JOIN_ACK -> print("%s -- %s", time, message.body());
            case ERROR -> print("%s !! %s", time, message.body());
            default -> print("%s ?? %s", time, message);
        }
    }

    @Override
    public void onRoster(String room, String[] members) {
        print("-- %s: %d present: %s", room, members.length,
                members.length == 0 ? "(nobody)" : String.join(", ", members));
    }

    @Override
    public void onDisconnected(String reason) {
        print("-- disconnected: %s", reason);
        alive = false;
    }

    @Override
    public void onError(String reason) {
        print("!! %s", reason);
    }

    private void print(String format, Object... args) {
        System.out.printf(format + "%n", args);
        System.out.print("> ");
        System.out.flush();
    }

    // ---- Input loop ------------------------------------------------------

    private void run(String host, int port, String user, String room) {
        client = new ChatClient(host, port, user, room, this);
        try {
            System.out.printf("Connecting to %s:%d as %s ...%n", host, port, user);
            client.connect();
        } catch (Exception e) {
            System.err.println("Connection failed: " + e.getMessage());
            return;
        }

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            if (client.isConnected()) {
                client.leave();
            }
        }));

        try (BufferedReader in = new BufferedReader(new InputStreamReader(System.in))) {
            System.out.print("> ");
            String line;
            while (alive && (line = in.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) {
                    System.out.print("> ");
                    continue;
                }

                if (line.equals("/help")) {
                    printHelp();
                    continue;
                }
                if (line.equals("/fp")) {
                    print("server fingerprint: %s", client.serverFingerprint());
                    continue;
                }
                if (line.equals("/quit") || line.equals("/exit")) {
                    client.leave();
                    break;
                }

                client.sendChat(line);
                System.out.print("> ");
            }
        } catch (Exception e) {
            System.err.println("Input loop ended: " + e.getMessage());
        } finally {
            client.close();
            System.out.println("Bye.");
        }
    }

    private void printHelp() {
        System.out.println("""
                  /who            list people in the current room
                  /rooms          list rooms on the server
                  /join <room>    move to another room
                  /msg <u> <text> private message
                  /fp             show the server key fingerprint (local)
                  /quit           disconnect
                """);
        System.out.print("> ");
    }

    // ---- Entry point -----------------------------------------------------

    public static void main(String[] args) {
        String host = "127.0.0.1";
        int port = Protocol.DEFAULT_TCP_PORT;
        String user = System.getProperty("user.name", "guest");
        String room = "lobby";

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--host", "-H" -> host = next(args, ++i, "--host");
                case "--port", "-p" -> port = Integer.parseInt(next(args, ++i, "--port"));
                case "--user", "-u" -> user = next(args, ++i, "--user");
                case "--room", "-r" -> room = next(args, ++i, "--room");
                case "--verbose", "-v" -> Log.setLevel(Log.Level.DEBUG);
                case "--discover", "-d" -> {
                    DiscoveryClient.Server found = DiscoveryClient.findFirst(4000);
                    if (found == null) {
                        System.err.println("No server announced itself within 4s.");
                        System.exit(1);
                    }
                    System.out.printf("Found %s at %s:%d (%d users, %d rooms)%n",
                            found.hostname(), found.address(), found.tcpPort(),
                            found.users(), found.rooms());
                    host = found.address();
                    port = found.tcpPort();
                }
                case "--help", "-h" -> {
                    System.out.println("""
                            Usage: ConsoleClient [options]

                              -H, --host <addr>  server address (default 127.0.0.1)
                              -p, --port <n>     server port (default 5555)
                              -u, --user <name>  username, 2-32 chars of A-Z a-z 0-9 . _ -
                              -r, --room <name>  room to join (default lobby)
                              -d, --discover     find a server on the LAN over UDP
                              -v, --verbose      debug logging
                            """);
                    return;
                }
                default -> {
                    System.err.println("unknown argument: " + args[i]
                            + " (args were " + Arrays.toString(args) + ")");
                    System.exit(2);
                }
            }
        }

        new ConsoleClient().run(host, port, user, room);
    }

    private static String next(String[] args, int i, String flag) {
        if (i >= args.length) {
            System.err.println(flag + " needs a value");
            System.exit(2);
        }
        return args[i];
    }
}
