package com.securechat.protocol;

import java.io.IOException;

/**
 * Raised when a peer sends something that violates the wire format.
 *
 * <p>Extends {@link IOException} because a protocol violation and a socket
 * failure lead to the same outcome: the connection is closed. Callers that
 * need to distinguish them can catch this type first.
 */
public class ProtocolException extends IOException {

    private static final long serialVersionUID = 1L;

    public ProtocolException(String message) {
        super(message);
    }

    public ProtocolException(String message, Throwable cause) {
        super(message, cause);
    }
}
