package com.securechat.android;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.net.wifi.WifiManager;
import android.os.Binder;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;

import com.securechat.client.ChatClient;
import com.securechat.protocol.Message;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Owns the {@link ChatClient} for the lifetime of the chat session.
 *
 * <p>The connection lives in a Service rather than an Activity for one
 * concrete reason: an Activity is destroyed and recreated on every
 * configuration change, and a rotation would otherwise tear down the socket
 * and force a fresh RSA handshake. A bound Service survives that.
 *
 * <p>Three Android-specific responsibilities live here and nowhere else:
 *
 * <ol>
 *   <li>All socket work runs on a background executor. Touching a socket on
 *       the main thread throws {@code NetworkOnMainThreadException}.</li>
 *   <li>Callbacks from {@link ChatClient} arrive on its reader thread and are
 *       marshalled to the main looper before any observer sees them, because
 *       observers update views.</li>
 *   <li>A {@code MulticastLock} is held only while UDP discovery is running,
 *       because the Wi-Fi stack filters multicast otherwise.</li>
 * </ol>
 *
 * <p>{@code ChatClient} itself is unchanged from the desktop build.
 */
public class ChatConnectionService extends Service implements ChatClient.Listener {

    private static final String TAG = "ChatService";
    private static final String CHANNEL_ID = "securechat_connection";
    private static final int NOTIFICATION_ID = 1;

    /** Observers implemented by Activities. Always called on the main thread. */
    public interface Observer {
        void onConnectionEstablished(String serverFingerprint);

        void onMessageReceived(Message message);

        void onRosterChanged(String room, List<String> members);

        void onConnectionLost(String reason);
    }

    public class LocalBinder extends Binder {
        public ChatConnectionService getService() {
            return ChatConnectionService.this;
        }
    }

    private final IBinder binder = new LocalBinder();
    private final Handler mainThread = new Handler(Looper.getMainLooper());
    private final ExecutorService network = Executors.newSingleThreadExecutor();
    private final List<Observer> observers = new CopyOnWriteArrayList<>();
    private final List<Message> history = Collections.synchronizedList(new ArrayList<>());

    private ChatClient client;
    private WifiManager.MulticastLock multicastLock;
    private volatile String fingerprint = "";

    // ---- Service lifecycle ----------------------------------------------

    @Override
    public void onCreate() {
        super.onCreate();
        createNotificationChannel();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return binder;
    }

    @Override
    public void onDestroy() {
        disconnect();
        network.shutdownNow();
        releaseMulticastLock();
        super.onDestroy();
    }

    // ---- Public API for Activities --------------------------------------

    public void addObserver(Observer observer) {
        observers.add(observer);
        // Replay history so a rotated Activity does not come back empty.
        synchronized (history) {
            for (Message m : history) {
                observer.onMessageReceived(m);
            }
        }
    }

    public void removeObserver(Observer observer) {
        observers.remove(observer);
    }

    /** Connects on the network executor. Returns immediately. */
    public void connect(String host, int port, String username, String room) {
        if (client != null && client.isConnected()) {
            Log.w(TAG, "connect() called while already connected, ignoring");
            return;
        }

        startForeground(NOTIFICATION_ID, buildNotification("Connecting to " + host + " ..."));

        network.execute(() -> {
            try {
                client = new ChatClient(host, port, username, room, this);
                client.connect();
            } catch (Exception e) {
                Log.e(TAG, "connect failed", e);
                post(() -> {
                    for (Observer o : observers) {
                        o.onConnectionLost("Could not connect: " + e.getMessage());
                    }
                });
                stopForeground(true);
            }
        });
    }

    public void sendMessage(String text) {
        network.execute(() -> {
            try {
                if (client != null && client.isConnected()) {
                    client.sendChat(text);
                }
            } catch (Exception e) {
                Log.e(TAG, "send failed", e);
                post(() -> {
                    for (Observer o : observers) {
                        o.onConnectionLost("Send failed: " + e.getMessage());
                    }
                });
            }
        });
    }

    public void sendPrivate(String target, String text) {
        network.execute(() -> {
            try {
                if (client != null && client.isConnected()) {
                    client.sendPrivate(target, text);
                }
            } catch (Exception e) {
                Log.e(TAG, "private send failed", e);
            }
        });
    }

    public void disconnect() {
        network.execute(() -> {
            if (client != null) {
                client.leave();
                client = null;
            }
        });
        stopForeground(true);
    }

    public boolean isConnected() {
        return client != null && client.isConnected();
    }

    public String serverFingerprint() {
        return fingerprint;
    }

    // ---- Multicast lock, needed for UDP discovery -----------------------

    /**
     * Acquires the multicast lock. Without it the Wi-Fi driver filters
     * multicast frames for power reasons and discovery silently receives
     * nothing, which looks exactly like "no server on the network".
     */
    public void acquireMulticastLock() {
        if (multicastLock != null && multicastLock.isHeld()) {
            return;
        }
        WifiManager wifi = (WifiManager) getApplicationContext()
                .getSystemService(Context.WIFI_SERVICE);
        if (wifi == null) {
            Log.w(TAG, "no WifiManager, discovery will likely fail");
            return;
        }
        multicastLock = wifi.createMulticastLock("securechat-discovery");
        multicastLock.setReferenceCounted(true);
        multicastLock.acquire();
        Log.d(TAG, "multicast lock acquired");
    }

    public void releaseMulticastLock() {
        if (multicastLock != null && multicastLock.isHeld()) {
            multicastLock.release();
            Log.d(TAG, "multicast lock released");
        }
        multicastLock = null;
    }

    // ---- ChatClient.Listener, called on the reader thread ---------------

    @Override
    public void onConnected(String serverFingerprint) {
        this.fingerprint = serverFingerprint;
        updateNotification("Connected");
        post(() -> {
            for (Observer o : observers) {
                o.onConnectionEstablished(serverFingerprint);
            }
        });
    }

    @Override
    public void onMessage(Message message) {
        history.add(message);
        if (history.size() > 500) {
            history.remove(0);
        }
        post(() -> {
            for (Observer o : observers) {
                o.onMessageReceived(message);
            }
        });
    }

    @Override
    public void onRoster(String room, String[] members) {
        List<String> list = List.of(members);
        post(() -> {
            for (Observer o : observers) {
                o.onRosterChanged(room, list);
            }
        });
    }

    @Override
    public void onDisconnected(String reason) {
        updateNotification("Disconnected");
        post(() -> {
            for (Observer o : observers) {
                o.onConnectionLost(reason);
            }
        });
        stopForeground(true);
    }

    // ---- Internals -------------------------------------------------------

    /** Marshals to the main looper. Every observer callback goes through here. */
    private void post(Runnable action) {
        mainThread.post(action);
    }

    private void createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel channel = new NotificationChannel(
                    CHANNEL_ID, "Chat connection", NotificationManager.IMPORTANCE_LOW);
            channel.setDescription("Keeps the encrypted chat connection alive");
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager != null) {
                manager.createNotificationChannel(channel);
            }
        }
    }

    private Notification buildNotification(String status) {
        return new Notification.Builder(this, CHANNEL_ID)
                .setContentTitle("SecureChat")
                .setContentText(status)
                .setSmallIcon(android.R.drawable.ic_dialog_email)
                .setOngoing(true)
                .build();
    }

    private void updateNotification(String status) {
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.notify(NOTIFICATION_ID, buildNotification(status));
        }
    }
}
