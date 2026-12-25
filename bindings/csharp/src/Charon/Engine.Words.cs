using System.Text;
using Charon.Interop;

namespace Charon;

/// <content>Words, and the servers of named pipes.</content>
public sealed partial class Engine
{
    /// <summary>
    /// Waits until <see cref="WakeWordAsync"/> wakes the operation. Look at the word again
    /// afterwards. It fails with <see cref="ErrorKind.WouldBlock"/> if the word is not
    /// <paramref name="expected"/>, so a change just before is not missed.
    /// </summary>
    /// <remarks>
    /// Without io_uring this needs <see cref="Quirks.PoolMayWait"/>. Then each wait occupies a
    /// worker, a cancellation cannot end it once it runs, and the end of the engine waits until it
    /// is woken.
    /// </remarks>
    /// <param name="word">The word.</param>
    /// <param name="expected">What it must be for the wait to begin.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task WaitWordAsync(
        Word word, uint expected, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(word);
        return RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.WordWait(engine, word.Handle, expected, tag, out operation),
            cancellationToken);
    }

    /// <summary>Wakes waits for a word, the oldest first.</summary>
    /// <param name="word">The word.</param>
    /// <param name="most">The most waits to wake.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>How many it woke.</returns>
    public async Task<uint> WakeWordAsync(
        Word word, uint most = 1, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(word);
        Ended ended = await RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.WordWake(engine, word.Handle, most, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (uint)ended.Value;
    }

    /// <summary>
    /// Creates a server end of a named pipe. Each serves one client at a time:
    /// <see cref="CharonFile.ConnectPipeAsync"/> waits for one, and
    /// <see cref="CharonFile.DisconnectPipeAsync"/> ends it. Clients of other computers are
    /// refused, but every user of this one can read. Windows only.
    /// </summary>
    /// <param name="name">The name, which starts with <c>\\.\pipe\</c>.</param>
    /// <param name="modes">
    /// <see cref="OpenModes.Read"/>, <see cref="OpenModes.Write"/> or both, and
    /// <see cref="OpenModes.Exclusive"/> to fail if the pipe exists.
    /// </param>
    /// <returns>The server end.</returns>
    public CharonFile CreatePipeServer(
        string name, OpenModes modes = OpenModes.Read | OpenModes.Write)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(name);
        CharonException.ThrowIfRefused(
            Native.PipeServer(_handle, bytes, (nuint)bytes.Length, (uint)modes, out ulong file));
        return new CharonFile(this, file);
    }
}
