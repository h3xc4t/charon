package io.github.h3xc4t.charon;

import io.github.h3xc4t.charon.internal.Native;

import java.net.InetAddress;
import java.nio.charset.StandardCharsets;

/** An option of a new socket. */
public final class SocketSetting {
    private static final int MULTICAST_GROUP = 4;

    final Native.SocketOption raw;

    private SocketSetting(Native.SocketOption raw) {
        this.raw = raw;
    }

    /** An option whose value is a number. */
    public static SocketSetting of(StreamOption option, long value) {
        return new SocketSetting(new Native.SocketOption(option.number, value, null));
    }

    /** An option whose value is a name. */
    public static SocketSetting of(NameOption option, String name) {
        byte[] bytes = name.getBytes(StandardCharsets.UTF_8);
        return new SocketSetting(new Native.SocketOption(option.number, 0, bytes));
    }

    /**
     * Joins a multicast group. {@code networkInterface} is 0 for one that the system takes, else
     * for IPv4 an address of it as a number, 0x7f000001 for 127.0.0.1, and for IPv6 its index.
     */
    public static SocketSetting multicastGroup(InetAddress group, int networkInterface) {
        long number = Integer.toUnsignedLong(networkInterface);
        return new SocketSetting(
                new Native.SocketOption(MULTICAST_GROUP, number, group.getAddress()));
    }
}
