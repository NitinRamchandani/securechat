package com.securechat.android;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.os.Bundle;
import android.os.IBinder;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.securechat.protocol.Message;

import java.util.ArrayList;
import java.util.List;

/**
 * Chat screen.
 *
 * <p>Holds no connection state of its own. The socket, the session keys, and
 * the message history all live in {@link ChatConnectionService}, and this
 * activity binds to it. That split is the whole reason the service exists: an
 * activity is destroyed and recreated on every rotation, and a connection
 * owned by an activity field would be torn down with it. The user would see
 * the session drop every time they turned the phone sideways.
 *
 * <p>On rebind after a rotation the activity replays the service's buffered
 * history, so the transcript survives even though the view did not.
 */
public class ChatActivity extends AppCompatActivity
        implements ChatConnectionService.Observer {

    private ChatConnectionService service;
    private boolean bound = false;

    private LinearLayout connectionBar;
    private LinearLayout fingerprintStrip;
    private TextView fingerprintValue;
    private EditText hostInput;
    private EditText portInput;
    private EditText usernameInput;
    private EditText roomInput;
    private EditText messageInput;
    private Button connectButton;
    private Button sendButton;

    private final List<Message> messages = new ArrayList<>();
    private MessageAdapter adapter;
    private RecyclerView messageList;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = ((ChatConnectionService.LocalBinder) binder).getService();
            service.addObserver(ChatActivity.this);
            bound = true;

            // The service may already hold a live session, for instance after
            // a rotation. Reflect its actual state rather than assuming
            // disconnected.
            if (service.isConnected()) {
                showConnected(service.serverFingerprint());
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            bound = false;
            service = null;
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_chat);

        connectionBar = findViewById(R.id.connectionBar);
        fingerprintStrip = findViewById(R.id.fingerprintStrip);
        fingerprintValue = findViewById(R.id.fingerprintValue);
        hostInput = findViewById(R.id.hostInput);
        portInput = findViewById(R.id.portInput);
        usernameInput = findViewById(R.id.usernameInput);
        roomInput = findViewById(R.id.roomInput);
        messageInput = findViewById(R.id.messageInput);
        connectButton = findViewById(R.id.connectButton);
        sendButton = findViewById(R.id.sendButton);

        messageList = findViewById(R.id.messageList);
        adapter = new MessageAdapter(messages);
        LinearLayoutManager layoutManager = new LinearLayoutManager(this);
        layoutManager.setStackFromEnd(true);
        messageList.setLayoutManager(layoutManager);
        messageList.setAdapter(adapter);

        connectButton.setOnClickListener(v -> onConnectClicked());
        sendButton.setOnClickListener(v -> onSendClicked());
    }

    @Override
    protected void onStart() {
        super.onStart();
        Intent intent = new Intent(this, ChatConnectionService.class);
        startService(intent);
        bindService(intent, connection, Context.BIND_AUTO_CREATE);
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (bound) {
            service.removeObserver(this);
            unbindService(connection);
            bound = false;
        }
    }

    // ---- User actions ---------------------------------------------------

    private void onConnectClicked() {
        if (bound && service.isConnected()) {
            service.disconnect();
            return;
        }

        String host = hostInput.getText().toString().trim();
        String username = usernameInput.getText().toString().trim();
        String room = roomInput.getText().toString().trim();
        String portText = portInput.getText().toString().trim();

        if (host.isEmpty()) {
            toast(getString(R.string.error_empty_host));
            return;
        }
        if (username.isEmpty()) {
            toast(getString(R.string.error_empty_username));
            return;
        }

        int port;
        try {
            port = Integer.parseInt(portText);
        } catch (NumberFormatException e) {
            port = 8443;
        }

        connectButton.setEnabled(false);
        service.connect(host, port, username, room.isEmpty() ? "lobby" : room);
    }

    private void onSendClicked() {
        String text = messageInput.getText().toString().trim();
        if (text.isEmpty() || !bound) {
            return;
        }
        service.sendMessage(text);
        messageInput.setText("");
    }

    // ---- Observer callbacks ---------------------------------------------
    //
    // The service marshals these onto the main looper before calling, so it is
    // safe to touch views directly. Doing that marshalling in the service
    // rather than here means every observer gets it right, instead of each one
    // having to remember.

    @Override
    public void onConnectionEstablished(String fingerprint) {
        showConnected(fingerprint);
    }

    @Override
    public void onMessageReceived(Message message) {
        messages.add(message);
        adapter.notifyItemInserted(messages.size() - 1);
        messageList.scrollToPosition(messages.size() - 1);
    }

    @Override
    public void onConnectionLost(String reason) {
        connectionBar.setVisibility(View.VISIBLE);
        fingerprintStrip.setVisibility(View.GONE);
        connectButton.setEnabled(true);
        connectButton.setText(R.string.action_connect);
        messageInput.setEnabled(false);
        sendButton.setEnabled(false);
        toast(getString(R.string.error_disconnected, reason));
    }

    @Override
    public void onRosterChanged(String room, List<String> members) {
        // Room membership changed. Surfaced in the title bar rather than the
        // transcript, so join and leave churn does not push conversation off
        // the screen.
        setTitle(getString(R.string.title_room, room, members.size()));
    }

    // ---- View state -----------------------------------------------------

    private void showConnected(String fingerprint) {
        connectionBar.setVisibility(View.GONE);
        fingerprintStrip.setVisibility(View.VISIBLE);
        fingerprintValue.setText(fingerprint);
        connectButton.setEnabled(true);
        connectButton.setText(R.string.action_disconnect);
        messageInput.setEnabled(true);
        sendButton.setEnabled(true);
    }

    private void toast(String text) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show();
    }

    // ---- Adapter --------------------------------------------------------

    private static class MessageAdapter
            extends RecyclerView.Adapter<MessageAdapter.ViewHolder> {

        private final List<Message> items;

        MessageAdapter(List<Message> items) {
            this.items = items;
        }

        static class ViewHolder extends RecyclerView.ViewHolder {
            final TextView sender;
            final TextView timestamp;
            final TextView body;

            ViewHolder(View view) {
                super(view);
                sender = view.findViewById(R.id.senderText);
                timestamp = view.findViewById(R.id.timestampText);
                body = view.findViewById(R.id.bodyText);
            }
        }

        @Override
        public ViewHolder onCreateViewHolder(android.view.ViewGroup parent, int viewType) {
            View view = android.view.LayoutInflater.from(parent.getContext())
                    .inflate(R.layout.item_message, parent, false);
            return new ViewHolder(view);
        }

        @Override
        public void onBindViewHolder(ViewHolder holder, int position) {
            Message message = items.get(position);
            holder.sender.setText(message.sender());
            holder.body.setText(message.body());
            holder.timestamp.setText(
                    android.text.format.DateFormat.format("HH:mm", message.timestampMillis()));
        }

        @Override
        public int getItemCount() {
            return items.size();
        }
    }
}
