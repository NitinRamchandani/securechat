package com.securechat.server;

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Tracks who is connected and which room they are in.
 *
 * <p>Every method is safe to call from any handler thread. The maps are
 * concurrent and the compound operations that need atomicity use
 * {@code compute}, so a join and a leave racing on the same room cannot
 * produce a room that exists but holds no members, or a member registered to a
 * room that was just removed.
 */
public final class RoomRegistry {

    /** username -> handler. Usernames are unique across the whole server. */
    private final Map<String, ClientHandler> byUser = new ConcurrentHashMap<>();

    /** room -> set of usernames. */
    private final Map<String, Set<String>> rooms = new ConcurrentHashMap<>();

    /**
     * Registers a client under a username.
     *
     * @return true if the username was free, false if it is already taken
     */
    public boolean register(String username, ClientHandler handler) {
        return byUser.putIfAbsent(username, handler) == null;
    }

    /** Removes a client and evicts it from its room. */
    public void unregister(String username, String room) {
        byUser.remove(username);
        if (room == null || room.isEmpty()) {
            return;
        }
        rooms.computeIfPresent(room, (key, members) -> {
            members.remove(username);
            return members.isEmpty() ? null : members;
        });
    }

    /** Adds a user to a room, creating the room if needed. */
    public void join(String room, String username) {
        rooms.compute(room, (key, members) -> {
            Set<String> set = (members == null) ? ConcurrentHashMap.newKeySet() : members;
            set.add(username);
            return set;
        });
    }

    /** Moves a user between rooms atomically enough for chat semantics. */
    public void move(String username, String fromRoom, String toRoom) {
        if (fromRoom != null && !fromRoom.isEmpty()) {
            rooms.computeIfPresent(fromRoom, (key, members) -> {
                members.remove(username);
                return members.isEmpty() ? null : members;
            });
        }
        join(toRoom, username);
    }

    public ClientHandler handlerFor(String username) {
        return byUser.get(username);
    }

    public boolean isTaken(String username) {
        return byUser.containsKey(username);
    }

    public List<String> membersOf(String room) {
        Set<String> members = rooms.get(room);
        if (members == null) {
            return List.of();
        }
        return members.stream().sorted().collect(Collectors.toList());
    }

    /** Handlers for everyone in a room, excluding one username. */
    public List<ClientHandler> peersIn(String room, String excludeUser) {
        Set<String> members = rooms.get(room);
        if (members == null) {
            return List.of();
        }
        return members.stream()
                .filter(u -> !u.equals(excludeUser))
                .map(byUser::get)
                .filter(h -> h != null && h.isRunning())
                .collect(Collectors.toList());
    }

    public Collection<ClientHandler> allHandlers() {
        return byUser.values();
    }

    public List<String> roomNames() {
        return rooms.keySet().stream().sorted().collect(Collectors.toList());
    }

    public int userCount() {
        return byUser.size();
    }

    public int roomCount() {
        return rooms.size();
    }

    /** One-line summary for the server console. */
    public String summary() {
        return userCount() + " user(s) across " + roomCount() + " room(s): "
                + roomNames().stream()
                    .map(r -> r + "(" + membersOf(r).size() + ")")
                    .collect(Collectors.joining(", "));
    }
}
