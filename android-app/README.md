# Android client

The Android client reuses `com.securechat.crypto`, `com.securechat.protocol`,
and `com.securechat.client.ChatClient` unmodified. That reuse is the reason the
core has no third-party dependencies: everything it needs is in both Java SE
and the Android runtime.

## What is Android-specific

Only three things:

| Concern | Desktop | Android |
|---|---|---|
| Networking off the main thread | Optional | Mandatory, `NetworkOnMainThreadException` otherwise |
| Connection surviving a rotation | N/A | Bound `Service`, not an `Activity` field |
| Callback threading | Any thread prints fine | Must marshal to the main looper before touching views |

`ChatConnectionService` handles all three. `ChatClient` itself needs no changes.

## Wiring it up

1. Copy `../src/main/java/com/securechat/{crypto,protocol,client,util}` into
   `app/src/main/java/`, or add the core as a Gradle module:

   ```groovy
   // settings.gradle
   include ':core'
   project(':core').projectDir = new File('../src/main/java')
   ```

2. The manifest is already written: `src/main/AndroidManifest.xml`. Three
   declarations in it are not optional, and each has a failure mode that is
   hard to diagnose from the symptom:

   | Declaration | Without it |
   |---|---|
   | `CHANGE_WIFI_MULTICAST_STATE` | `MulticastLock` cannot be acquired, so discovery silently finds nothing and reports no error |
   | `foregroundServiceType="dataSync"` | `MissingForegroundServiceTypeException` on Android 14+ |
   | `POST_NOTIFICATIONS` | The foreground service starts and is killed, because API 33+ requires consent for the notification it must show |

3. Resources are in `src/main/res/`: `activity_chat.xml`, `item_message.xml`,
   `strings.xml`, `colors.xml`, and `themes.xml`.

4. `ChatActivity` binds to the service rather than owning the connection.
   That split is the point: an activity is destroyed and recreated on every
   rotation, so a socket held in an activity field drops the session every
   time the phone turns sideways.

## Multicast on Android

UDP discovery needs a `MulticastLock`, otherwise the Wi-Fi stack filters
multicast packets to save power and `DiscoveryClient` silently receives
nothing. This is the single most common reason discovery works on a laptop and
appears broken on a phone.

```java
WifiManager wifi = (WifiManager) getApplicationContext()
        .getSystemService(Context.WIFI_SERVICE);
WifiManager.MulticastLock lock = wifi.createMulticastLock("securechat");
lock.setReferenceCounted(true);
lock.acquire();
try {
    List<DiscoveryClient.Server> servers = DiscoveryClient.discover(5000);
} finally {
    lock.release();
}
```

Release it. Holding a multicast lock is a measurable battery cost.

## Cleartext traffic

The chat payload is encrypted by the application, but the socket is plain TCP,
so Android's default network security config blocks it on API 28 and above.
Either scope an exception:

```xml
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="true">10.10.10.0</domain>
    </domain-config>
</network-security-config>
```

or run the whole thing inside TLS. The scoped exception is correct for a lab
on a known subnet; `android:usesCleartextTraffic="true"` application-wide is
not, because it also permits every other cleartext connection the app might
make.

## Key storage

The current build generates an identity key pair per run, so nothing persists
and nothing needs protecting. If persistence is added, the key belongs in the
Android Keystore:

```java
KeyPairGenerator gen = KeyPairGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
gen.initialize(new KeyGenParameterSpec.Builder("securechat_identity",
        KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
        .setDigests(KeyProperties.DIGEST_SHA256)
        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
        .setUserAuthenticationRequired(false)
        .build());
```

On a device with a hardware-backed keystore the private key never enters app
memory. Never `SharedPreferences`, which is a plaintext XML file readable by
anything with root or a backup.

## Doze and background limits

A chat connection is exactly the kind of long-lived socket the Android power
management model is built to kill. Options, in order of increasing correctness
and effort:

1. **Foreground service with a notification.** Works, honest to the user,
   what `ChatConnectionService` does.
2. **Reconnect on resume.** Accept that the socket dies in the background and
   re-handshake when the app comes forward. Cheap, loses messages.
3. **Firebase Cloud Messaging to wake the app.** The correct production
   answer. Requires server-side push infrastructure and is out of scope here.

## Layout

```
android-app/
├── README.md
├── src/main/java/com/securechat/android/
│   ├── ChatConnectionService.java   bound service, owns the ChatClient
│   ├── ChatActivity.java            UI, binds to the service
│   └── MessageAdapter.java          RecyclerView adapter
└── src/main/res/
    ├── layout/activity_chat.xml
    └── values/strings.xml
```

## What is here, and what is not

| File | Status |
|---|---|
| `ChatConnectionService.java` | Complete |
| `ChatActivity.java` | Complete |
| `AndroidManifest.xml` | Complete |
| `res/` layouts, strings, colors, theme | Complete |
| `build.gradle`, Gradle wrapper, launcher icon | **Not included** |

This is a source module, not a buildable Gradle project. Drop these files into
an Android Studio project, add the core packages from `../src/main/java`, and
supply `@mipmap/ic_launcher` plus AndroidX dependencies
(`appcompat`, `recyclerview`, `material`).

The desktop client and server in `../src` build and run standalone with no
Android tooling at all. `../scripts/build.sh` compiles them, and
`../scripts/run-tests.sh` runs the full suite.
