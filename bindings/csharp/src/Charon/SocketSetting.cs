using System.Net;
using System.Text;

namespace Charon;

/// <summary>An option of a new socket.</summary>
public sealed class SocketSetting
{
    private const uint MulticastGroupNumber = 4;

    /// <summary>An option with a number.</summary>
    /// <param name="option">Which.</param>
    /// <param name="value">Its value.</param>
    public SocketSetting(StreamOption option, ulong value) => (Option, Value) = ((uint)option, value);

    /// <summary>An option with a name.</summary>
    /// <param name="option">Which.</param>
    /// <param name="name">Its value.</param>
    public SocketSetting(NameOption option, string name) =>
        (Option, Bytes) = ((uint)option, Encoding.UTF8.GetBytes(name));

    private SocketSetting(byte[] group, uint index) =>
        (Option, Value, Bytes) = (MulticastGroupNumber, index, group);

    internal uint Option { get; }

    internal ulong Value { get; }

    internal byte[]? Bytes { get; }

    /// <summary>Joins a multicast group.</summary>
    /// <param name="address">The address of the group.</param>
    /// <param name="networkInterface">
    /// 0 for one that the system takes, else for IPv4 an address of it as a number, 0x7f000001 for
    /// 127.0.0.1, and for IPv6 its index.
    /// </param>
    /// <returns>The setting.</returns>
    public static SocketSetting MulticastGroup(IPAddress address, uint networkInterface = 0)
    {
        ArgumentNullException.ThrowIfNull(address);
        return new SocketSetting(address.GetAddressBytes(), networkInterface);
    }
}
