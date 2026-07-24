# SecureChat

Multi-user encrypted chat. Java SE core with a console client, an Android
client built on the same classes, TCP for the message stream, and UDP for LAN
server discovery.

No third-party dependencies. Everything is JDK: `javax.crypto` for the record
layer, `java.net` for sockets, `java.util.concurrent` for the thread pool. That
constraint is what lets the identical protocol and crypto classes run on the
desktop and inside an Android service without a dependency tree.

---

## What it does

- **Authenticated key exchange.** RSA-2048 identity keys, OAEP-wrapped AES-256
  session key, server signature over the full handshake transcript, and a
  client FINISHED record that proves key recovery.
- **Authenticated encryption per message.** AES-256-GCM, fresh 12-byte IV
  every record, sequence number bound in as additional authenticated data.
- **Replay rejection.** Sliding window over inbound sequence numbers.
- **Multiple rooms** with join, move, roster, and private messages.
- **UDP discovery.** The server multicasts a presence beacon so clients find it
  without being configured with an address.
- **Per-connection rate limiting** via a token bucket.
- **Key fingerprints** shown on both ends for out-of-band verification.

---

## Build and run

Needs a JDK 17 or newer. Nothing else.

```bash
git clone https://github.com/NitinRamchandani/securechat.git
cd securechat
./scripts/build.sh
```

Terminal 1:

```bash
java -cp build/classes com.securechat.server.ChatServer
```

Terminal 2 and 3:

```bash
java -cp build/classes com.securechat.client.ConsoleClient --user alice --room dev
java -cp build/classes com.securechat.client.ConsoleClient --user bob   --room dev
```

Find a server on the LAN instead of typing its address:

```bash
java -cp build/classes com.securechat.client.ConsoleClient --discover --user alice
```

Maven and Eclipse both work: `mvn package`, or File > Import > Existing Maven
Projects.

---

## Tests

```bash
./scripts/run-tests.sh
```

27 cases covering the crypto primitives, the wire format, the rate limiter,
and a live two-client end-to-end exchange against a real server on a real
socket.

```
27 passed, 0 failed in 8.8s
```

The interesting ones are the negative cases: a flipped ciphertext bit, a wrong
key, a mismatched AAD, a truncated record, a bad frame magic, and a declared
frame length of `Integer.MAX_VALUE`. Each must fail, and each fails for the
right reason rather than by accident.

---

## Commands

| Command | Effect |
|---|---|
| `/who` | roster for the current room |
| `/rooms` | rooms on the server |
| `/join <room>` | move rooms |
| `/msg <user> <text>` | private message |
| `/fp` | show the server key fingerprint, computed locally |
| `/quit` | disconnect |

---

## Why TCP and UDP both

Not because the brief said so. They do different jobs:

**TCP carries chat.** Messages must arrive, in order, exactly once. That is
what TCP provides. Rebuilding retransmission and ordering on UDP for a chat
stream would be reimplementing TCP, worse.

**UDP carries discovery.** The server multicasts `SCHT|2|5555|host|users|rooms`
every five seconds. A lost beacon costs nothing because another arrives
shortly, and multicast is one packet to every listener rather than N
connections. Doing this over TCP would require connecting to a server whose
address is the thing you are trying to discover.

The beacon is unauthenticated and says so. It tells a client where to knock.
The TCP handshake establishes who actually answered.

---

## Protocol

```
Frame:   int magic | byte version | int length | bytes payload
Record:  long sequence | 12-byte IV | ciphertext | 16-byte GCM tag
Message: type | seq | timestamp | sender | room | target | body
```

The length prefix exists because TCP has no message boundaries; one 400-byte
write can arrive as reads of 120 and 280, or coalesced with the next message.
Everything above `Framer` assumes discrete messages, so the boundaries are
reintroduced there. The declared length is bounds checked before it sizes any
allocation.

Full detail: `docs/protocol.md`.

---

## Security properties

| Property | Provided | Mechanism |
|---|---|---|
| Confidentiality in transit | Yes | AES-256-GCM |
| Integrity in transit | Yes | GCM tag, 128-bit |
| Server authentication | Yes | RSA signature over the transcript |
| Replay resistance | Yes | Sequence in AAD, sliding window |
| Client authentication | Partial | Proof of key recovery, no persistent identity |
| End-to-end encryption | **No** | The server decrypts to route |
| Forward secrecy | **No** | RSA key wrap, not ephemeral DH |

The last two are the honest limitations. The server sees plaintext because it
routes messages, and a compromised server private key decrypts any recorded
past session. `docs/threat-model.md` covers what an ECDHE handshake and a
double-ratchet layer would change and why neither is in scope here.

---

## Layout

```
src/main/java/com/securechat/
├── crypto/
│   ├── CryptoUtils.java      AES-GCM, RSA-OAEP, signatures, fingerprints
│   └── SecureChannel.java    handshake, record layer, replay window
├── protocol/
│   ├── Protocol.java         constants and limits
│   ├── MessageType.java      wire types
│   ├── Message.java          model plus serialisation
│   ├── Framer.java           length-prefixed framing
│   └── ProtocolException.java
├── server/
│   ├── ChatServer.java       accept loop, thread pool
│   ├── ClientHandler.java    per-connection state machine
│   ├── RoomRegistry.java     concurrent user and room state
│   └── PresenceBeacon.java   UDP multicast beacon and probe responder
├── client/
│   ├── ChatClient.java       UI-agnostic client core
│   ├── ConsoleClient.java    terminal front end
│   └── DiscoveryClient.java  UDP discovery
└── util/
    ├── Log.java
    └── RateLimiter.java      token bucket

android-app/                  Android module, see android-app/README.md
├── src/main/AndroidManifest.xml
├── src/main/java/com/securechat/android/
│   ├── ChatConnectionService.java   bound service, owns the connection
│   └── ChatActivity.java            binds to it, holds no session state
└── src/main/res/                    layouts, strings, colours, theme
docs/                         protocol spec, threat model
scripts/                      build.sh, run-tests.sh, demo.sh
```

---

## License

MIT. See `LICENSE`.
