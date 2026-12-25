namespace Charon;

/// <summary>What can happen to a file or directory.</summary>
[Flags]
public enum FileChanges
{
    /// <summary>Nothing.</summary>
    None = 0,

    /// <summary>A name of the file was removed. It may have others.</summary>
    Delete = 1 << 0,

    /// <summary>The contents changed, or the entries of a directory.</summary>
    Write = 1 << 1,

    /// <summary>A write made the file longer.</summary>
    Extend = 1 << 2,

    /// <summary>The attributes changed, or the size by truncation.</summary>
    Attributes = 1 << 3,

    /// <summary>The file got another name.</summary>
    Link = 1 << 4,

    /// <summary>The file was renamed.</summary>
    Rename = 1 << 5,

    /// <summary>The file system was unmounted. This ends each watch.</summary>
    Revoke = 1 << 6,
}

/// <summary>The parity bit of a serial line.</summary>
public enum SerialParity
{
    /// <summary>No parity bit.</summary>
    None = 0,

    /// <summary>Even parity.</summary>
    Even = 1,

    /// <summary>Odd parity.</summary>
    Odd = 2,
}

/// <summary>How the ends of a serial line stop each other.</summary>
public enum SerialFlow
{
    /// <summary>Not at all.</summary>
    None = 0,

    /// <summary>The RTS and CTS lines.</summary>
    Hardware = 1,

    /// <summary>The characters XON and XOFF.</summary>
    Software = 2,
}

/// <summary>What a serial line has not given or sent yet.</summary>
[Flags]
public enum SerialQueues
{
    /// <summary>Nothing.</summary>
    None = 0,

    /// <summary>Bytes that came and were not read.</summary>
    Received = 1 << 0,

    /// <summary>Bytes that were written and not sent.</summary>
    Unsent = 1 << 1,
}

/// <summary>What can happen on a serial line.</summary>
[Flags]
public enum LineEvents
{
    /// <summary>Nothing.</summary>
    None = 0,

    /// <summary>A byte arrived. Windows only.</summary>
    Input = 1 << 0,

    /// <summary>The last byte to send left the buffer. Windows only.</summary>
    OutputEmpty = 1 << 2,

    /// <summary>Clear to send changed.</summary>
    Cts = 1 << 3,

    /// <summary>Data set ready changed.</summary>
    Dsr = 1 << 4,

    /// <summary>Carrier detect changed.</summary>
    Carrier = 1 << 5,

    /// <summary>The peer sent a break. Windows only.</summary>
    Break = 1 << 6,

    /// <summary>A byte arrived broken or was lost. Windows only.</summary>
    Error = 1 << 7,

    /// <summary>The line rang, or stopped to.</summary>
    Ring = 1 << 8,
}

/// <summary>A kind of transfer with an I2C device.</summary>
public enum SmbusTransfer
{
    /// <summary>Only the address, with the read bit.</summary>
    QuickRead = 0,

    /// <summary>Only the address, with the write bit.</summary>
    QuickWrite = 1,

    /// <summary>Read a byte without a command.</summary>
    ReceiveByte = 2,

    /// <summary>Write a byte without a command.</summary>
    SendByte = 3,

    /// <summary>Read the byte at a command.</summary>
    ReadByte = 4,

    /// <summary>Write a byte at a command.</summary>
    WriteByte = 5,

    /// <summary>Read the word at a command.</summary>
    ReadWord = 6,

    /// <summary>Write a word at a command.</summary>
    WriteWord = 7,
}

/// <summary>How a serial line sends and receives.</summary>
/// <param name="Baud">Bits per second.</param>
/// <param name="DataBits">Bits of a character, 5 to 8.</param>
/// <param name="Parity">The parity bit.</param>
/// <param name="StopBits">1 or 2.</param>
/// <param name="Flow">How the ends stop each other.</param>
public sealed record SerialSettings(
    int Baud,
    int DataBits = 8,
    SerialParity Parity = SerialParity.None,
    int StopBits = 1,
    SerialFlow Flow = SerialFlow.None);
