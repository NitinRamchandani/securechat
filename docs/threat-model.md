# Threat model

Stating plainly what this protects against and what it does not. A security
project that overclaims is worse than one that claims nothing, because someone
will believe it.

## Assets

| Asset | Why it matters |
|---|---|
| Message contents | The point of the application |
| Room membership | Reveals who talks to whom |
| Server private key | Compromise decrypts every recorded past session |
| Usernames | Weak identity, but identity |

## Adversaries

### A1: passive network observer

On the same LAN, or upstream, running a packet capture.

**Mitigated.** Message contents are AES-256-GCM. The observer sees frame sizes,
timing, and endpoint addresses. Traffic analysis is not addressed: a long
message looks long, and a burst of activity is visible as a burst.

### A2: active man in the middle

Can intercept, alter, drop, and inject.

**Mitigated for tampering.** Any altered record fails the GCM tag and the
connection drops. Reordering fails because the sequence is in the AAD.

**Mitigated for key substitution, conditionally.** The server signs the
handshake transcript, so an attacker substituting its own public key
invalidates the signature. That check is only meaningful if the client knows
the right key. On a first connection it does not, which is why both ends print
the SHA-256 fingerprint and the client is told to compare it out of band. This
is trust on first use. Without the comparison, a first-contact MITM succeeds.

**Not mitigated: denial of service.** An active attacker can drop packets or
exhaust connections. Rate limiting and the 256-client cap raise the cost, they
do not remove the exposure.

### A3: a malicious client

A legitimate participant who sends hostile input.

**Mitigated.**

| Attack | Defence |
|---|---|
| Impersonating another user | Server overwrites `sender` on every message |
| Username collision | `putIfAbsent` in the registry, join refused |
| Oversized fields | Bounds checked at encode and decode |
| Absurd frame length | Range checked before allocation |
| Flooding | Token bucket, 10/s per connection |
| Malformed frames | Typed `ProtocolException`, connection closed |
| Replay of captured records | Sequence window |

**Not mitigated: content.** Nothing inspects message text. A client can send
anything a client can send.

### A4: a compromised server

**Not mitigated, and this is the main structural limitation.** The server
decrypts every message in order to route it. Whoever controls the server reads
everything and can inject messages attributed to any user.

Fixing this requires end-to-end encryption: clients negotiate keys with each
other, the server only relays ciphertext. That means per-recipient key
agreement, group key management, and a story for what happens when a member
joins mid-conversation. It is a different and much larger project, and
pretending otherwise would be the overclaim this document exists to avoid.

### A5: an attacker who later obtains the server private key

**Not mitigated.** The session key is wrapped with the server's long-term RSA
key. Anyone holding that key and a recorded session recovers the session key
and decrypts the whole conversation retroactively.

The fix is forward secrecy through ephemeral Diffie-Hellman: both sides
generate a throwaway ECDH key pair per session, derive the session key from the
shared secret, sign the ephemeral public keys with the long-term identity keys,
and discard the ephemeral private keys afterwards. The long-term key then only
authenticates and never encrypts, so compromising it later allows impersonation
going forward but reveals nothing recorded previously.

Concretely, `SecureChannel.handshakeAsServer` would generate an
`X25519` key pair, sign the transcript including both ephemeral publics, and
derive the AES key via HKDF over the shared secret. The record layer would not
change at all. This is the single highest-value improvement available to the
project and it is a contained change.

### A6: physical access to a client device

**Partially mitigated.** Session keys live only in memory. Identity key pairs
are regenerated per run in the current build, so there is nothing persistent
to steal. On Android, if key persistence is added, it belongs in the Android
Keystore with hardware backing where available, never in
`SharedPreferences`.

## Cryptographic choices and their alternatives

| Choice | Why | Rejected alternative |
|---|---|---|
| AES-256-GCM | Authenticated; tampering fails to decrypt | AES-CBC: needs a separate MAC, and encrypt-then-MAC is easy to get wrong |
| Random 12-byte IV | GCM's native nonce size, no internal derivation | Counter IV: catastrophic if state resets and a value repeats |
| RSA-OAEP | No padding oracle | PKCS#1 v1.5: known padding-oracle attacks |
| RSA-2048 | Adequate, widely supported, works on Android | RSA-4096: slower keygen with little practical gain here |
| SHA-256 fingerprints | Short enough to read aloud | Trusting the key the socket delivers |
| Sequence in AAD | Binds ordering to the tag at no extra cost | Ordering unchecked, records replayable |

## Known open items

1. No forward secrecy. See A5. Highest priority.
2. No end-to-end encryption. See A4. Structural.
3. Trust on first use only. A pinned key store on the client would close the
   first-contact window for repeat connections.
4. No client identity persistence, so no long-term client authentication.
5. No transport padding, so message length is observable.
6. Group membership is server-asserted; nothing cryptographically binds a
   roster to reality.
