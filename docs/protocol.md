# Wire protocol

Version 2. Everything is big-endian, which is `DataOutputStream`'s default and
network byte order.

## Layer stack

```
  Message      application semantics: type, sender, room, body
     |
  Record       AES-256-GCM: sequence | IV | ciphertext | tag
     |
  Frame        magic | version | length | payload
     |
  TCP          byte stream, no boundaries
```

## Frame

```
  offset  size  field
  0       4     magic     0x53434854 ("SCHT")
  4       1     version   0x02
  5       4     length    payload byte count, 0 .. 1048576
  9       n     payload
```

The magic catches a client that connected to the wrong service and turns it
into a clear error instead of a confusing decrypt failure. The length is read
from the network and is therefore hostile: it is range checked before it is
used to allocate, which is what stops a four-byte write of `0x7FFFFFFF` from
becoming a 2 GB allocation and an OOM.

## Handshake

```
  client                                             server
    |                                                  |
    |-- HELLO ---------------------------------------->|
    |     byte  0x01                                    |
    |     byte  version                                 |
    |     int   len, bytes clientPubKey (X.509 SPKI)    |
    |                                                   |  K = random AES-256
    |<-- SERVER_HELLO ----------------------------------|
    |     byte  0x02                                    |
    |     int   len, bytes serverPubKey                 |
    |     int   len, bytes RSA-OAEP(clientPub, K)       |
    |     int   len, bytes nonce (32 random)            |
    |     int   len, bytes Sign(serverPriv, transcript) |
    |                                                   |
    |  verify signature over transcript                 |
    |  K = RSA-OAEP-unwrap(clientPriv, wrapped)         |
    |                                                   |
    |-- FINISHED -------------------------------------->|
    |     byte  0x03                                    |
    |     int   len, bytes AES-GCM(K, nonce, aad=0x03)  |
    |                                     verify nonce  |
    |                                                   |
    |============ channel established ==================|
```

`transcript = HELLO || serverPubKey || wrappedKey || nonce`

The signature covers all four so a man in the middle cannot swap in its own
public key without invalidating it. FINISHED proves the client actually
recovered `K`, which prevents an attacker who replayed a captured SERVER_HELLO
from ending up with a channel it cannot read.

## Record

Every post-handshake frame:

```
  offset  size  field
  0       8     sequence   monotonic per direction, starts at 1
  8       12    IV         fresh random per record
  20      n     ciphertext
  20+n    16    GCM tag
```

The sequence number is passed to GCM as additional authenticated data. It is
therefore covered by the tag but not encrypted, so the receiver can read it
before decrypting and check it against the replay window. An attacker cannot
renumber a record without the tag failing.

## Replay window

512 slots. Rules:

| Condition | Action |
|---|---|
| `seq > highest` | accept, advance the window |
| `seq <= 0` | reject |
| `highest - seq >= 512` | reject, too old to judge |
| slot already marked | reject, duplicate |
| otherwise | accept, mark the slot |

A window rather than a strict counter, so a handful of records reordered under
load are tolerated while a replay from a captured session is not.

## Message body

```
  byte    type
  long    sequence
  long    timestampMillis      sender clock, advisory
  ushort  senderLen, bytes     UTF-8, max 32
  ushort  roomLen,   bytes     UTF-8, max 48
  ushort  targetLen, bytes     UTF-8, max 32, empty unless PRIVATE
  int     bodyLen,   bytes     UTF-8, max 65536
```

The server overwrites `sender` on every outbound message with the username it
assigned at JOIN. The client's value is never trusted, which is what stops one
user impersonating another by editing a field.

## Types

| Value | Name | Direction | Body |
|---|---|---|---|
| 0x01 | JOIN | C to S | empty, uses sender and room |
| 0x02 | JOIN_ACK | S to C | confirmation text |
| 0x10 | CHAT | both | message text |
| 0x11 | PRIVATE | both | message text, uses target |
| 0x20 | ROSTER | S to C | comma-separated usernames |
| 0x21 | PRESENCE | S to C | join or leave notice |
| 0x30 | PING | both | empty |
| 0x31 | PONG | both | empty |
| 0x40 | LEAVE | C to S | empty |
| 0x7F | ERROR | S to C | reason |

Wire values are explicit rather than `ordinal()`, so reordering the enum
cannot silently change the protocol.

## Discovery, UDP

Multicast to `239.255.42.99:5556`, TTL 1 so it stays on the local segment.

```
  SCHT|<version>|<tcpPort>|<hostname>|<userCount>|<roomCount>
```

Unicast probe to the same port: send `WHERE`, receive `HERE|` followed by the
same payload. Useful when a client would otherwise wait up to a full five-
second beacon interval.

Unauthenticated by design. It carries no secrets and grants no trust.

## Limits

| Limit | Value | Enforced |
|---|---|---|
| Frame | 1 MiB | `Framer` both directions |
| Body | 64 KiB | `Message` encode and decode |
| Username | 32 bytes | encode, decode, and JOIN regex |
| Room | 48 bytes | encode and decode |
| Clients | 256 | `ChatServer` accept loop |
| Rate | 10 msg/s | `RateLimiter`, per connection |
| Read timeout | 120 s | socket `SO_TIMEOUT` |
| Keepalive | 45 s | client PING thread |
