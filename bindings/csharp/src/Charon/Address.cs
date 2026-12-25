using System.Net;
using System.Text;
using Charon.Interop;

namespace Charon;

/// <summary>The kind of the address of a socket.</summary>
public enum AddressKind
{
    /// <summary>A Unix-domain socket without a name.</summary>
    Unnamed = 0,

    /// <summary>An IPv4 address and port.</summary>
    IPv4 = 1,

    /// <summary>An IPv6 address and port.</summary>
    IPv6 = 2,

    /// <summary>The path of a Unix-domain socket.</summary>
    Unix = 3,

    /// <summary>An abstract name of a Unix-domain socket, on Linux.</summary>
    UnixAbstract = 4,

    /// <summary>A virtual machine, on Linux and macOS.</summary>
    VirtualMachine = 5,
}

/// <summary>The address of a socket.</summary>
public abstract record Address
{
    private protected Address()
    {
    }

    /// <summary>An IPv4 or IPv6 address and port.</summary>
    public static implicit operator Address(IPEndPoint endPoint) => FromIPEndPoint(endPoint);

    /// <summary>An IPv4 or IPv6 address and port.</summary>
    /// <param name="endPoint">The address and port.</param>
    public static Address FromIPEndPoint(IPEndPoint endPoint) => new InternetAddress(endPoint);

    internal abstract RawAddress ToRaw();

    private protected static RawAddress Raw(
        AddressKind kind, ReadOnlySpan<byte> bytes, uint port = 0, uint number = 0)
    {
        if (bytes.Length > AddressBytes.Size)
        {
            throw new CharonException(ErrorKind.InvalidInput);
        }

        RawAddress raw = new()
        {
            Family = (uint)kind,
            Port = port,
            Number = number,
            Length = (uint)bytes.Length,
        };
        bytes.CopyTo(raw.Bytes);
        return raw;
    }

    internal static Address From(in RawAddress raw)
    {
        ReadOnlySpan<byte> all = raw.Bytes;
        ReadOnlySpan<byte> name = all[..Math.Min((int)raw.Length, all.Length)];
        return (AddressKind)raw.Family switch
        {
            AddressKind.Unnamed => new UnnamedAddress(),
            AddressKind.IPv4 => new IPEndPoint(new IPAddress(all[..4]), (int)raw.Port),
            AddressKind.IPv6 => new IPEndPoint(new IPAddress(all[..16], raw.Number), (int)raw.Port),
            AddressKind.Unix => new UnixAddress(PathOf(name)),
            AddressKind.UnixAbstract => new UnixAbstractAddress(name.ToArray()),
            AddressKind.VirtualMachine => new VirtualMachineAddress(raw.Number, raw.Port),
            _ => throw new CharonException(ErrorKind.Unsupported),
        };
    }

    private static string PathOf(ReadOnlySpan<byte> path)
    {
        try
        {
            return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(path);
        }
        catch (DecoderFallbackException)
        {
            throw new CharonException(ErrorKind.Unsupported);
        }
    }
}

/// <summary>An IPv4 or IPv6 address and port.</summary>
/// <param name="EndPoint">The address and port.</param>
public sealed record InternetAddress(IPEndPoint EndPoint) : Address
{
    internal override RawAddress ToRaw()
    {
        IPAddress address = EndPoint.Address;
        bool isIPv6 = address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6;
        return Raw(
            isIPv6 ? AddressKind.IPv6 : AddressKind.IPv4,
            address.GetAddressBytes(),
            (uint)EndPoint.Port,
            isIPv6 ? (uint)address.ScopeId : 0);
    }
}

/// <summary>The path of a Unix-domain socket.</summary>
/// <param name="Path">The path.</param>
public sealed record UnixAddress(string Path) : Address
{
    internal override RawAddress ToRaw() => Raw(AddressKind.Unix, Encoding.UTF8.GetBytes(Path));
}

/// <summary>A name without a file, on Linux.</summary>
/// <param name="Name">The name, without the zero byte before it.</param>
public sealed record UnixAbstractAddress(ReadOnlyMemory<byte> Name) : Address
{
    /// <inheritdoc/>
    public bool Equals(UnixAbstractAddress? other) =>
        other is not null && Name.Span.SequenceEqual(other.Name.Span);

    /// <inheritdoc/>
    public override int GetHashCode()
    {
        HashCode hash = default;
        hash.AddBytes(Name.Span);
        return hash.ToHashCode();
    }

    internal override RawAddress ToRaw() => Raw(AddressKind.UnixAbstract, Name.Span);
}

/// <summary>A virtual machine, on Linux and macOS.</summary>
/// <param name="ContextId">The context identifier (CID) of the machine.</param>
/// <param name="Port">The port.</param>
public sealed record VirtualMachineAddress(uint ContextId, uint Port) : Address
{
    internal override RawAddress ToRaw() => Raw(AddressKind.VirtualMachine, [], Port, ContextId);
}

/// <summary>A Unix-domain socket without a name. No operation takes it.</summary>
public sealed record UnnamedAddress : Address
{
    internal override RawAddress ToRaw() => Raw(AddressKind.Unnamed, []);
}
