using Charon.Interop;

namespace Charon;

/// <content>What a file has if it is a device, and changes of a file.</content>
public sealed partial class CharonFile
{
    /// <summary>
    /// Waits for one of these changes of the file or directory. Linux needs io_uring, and illumos
    /// and Solaris need <see cref="Quirks.WatchMissesTruncation"/>. Windows takes only a directory,
    /// and only changes of its entries and attributes.
    /// </summary>
    /// <param name="changes">What to wait for.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>What happened.</returns>
    public async Task<FileChanges> WatchAsync(
        FileChanges changes, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.Watch(engine, Number, (uint)changes, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (FileChanges)ended.Value;
    }

    /// <summary>
    /// Waits for the work behind a <c>sync_file</c> of Linux, such as that of a GPU.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task WaitFenceAsync(
        CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.FenceWait(engine, Number, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Puts a serial line in raw mode with these settings. If the system does not take all of
    /// them, it gets the old ones back.
    /// </summary>
    /// <param name="settings">The settings.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task ConfigureSerialAsync(
        SerialSettings settings, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(settings);
        RawSerial raw = new(
            (uint)Engine.Whole(settings.Baud),
            (uint)Engine.Whole(settings.DataBits),
            (uint)settings.Parity,
            (uint)Engine.Whole(settings.StopBits),
            (uint)settings.Flow);
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SerialConfigure(engine, Number, in raw, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Discards bytes of a serial line that were not read, or not sent.
    /// </summary>
    /// <param name="queues">Which of them.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task DiscardSerialAsync(
        SerialQueues queues, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SerialDiscard(engine, Number, (uint)queues, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Refuses further opens of a serial line, or allows them again.
    /// </summary>
    /// <param name="exclusive">Whether to refuse them.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task SetExclusiveAsync(
        bool exclusive, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SerialExclusive(engine, Number, exclusive ? 1u : 0u, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Waits until a serial line has sent everything. This needs <see
    /// cref="Quirks.PoolMayWait"/>.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task DrainSerialAsync(
        CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SerialDrain(engine, Number, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Waits for one of these events of a serial line. Linux needs <see
    /// cref="Quirks.PoolMayWait"/>. Only Linux and Windows have this.
    /// </summary>
    /// <param name="events">What to wait for.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>What happened.</returns>
    public async Task<LineEvents> WaitSerialAsync(
        LineEvents events, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.SerialWait(engine, Number, (uint)events, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (LineEvents)ended.Value;
    }

    /// <summary>
    /// Asks an I2C adapter of Linux for its functions.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The bits <c>I2C_FUNC_*</c>.</returns>
    public async Task<uint> GetI2cFunctionsAsync(
        CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.I2cFunctions(engine, Number, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (uint)ended.Value;
    }

    /// <summary>
    /// Selects the device that later transfers go to.
    /// </summary>
    /// <param name="address">Its address, from 0 to 127.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task SelectI2cAsync(
        byte address, CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.I2cSelect(engine, Number, address, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Runs an SMBus transfer with the selected device.
    /// </summary>
    /// <param name="transfer">What to do.</param>
    /// <param name="command">The command, or 0 for a transfer that has none.</param>
    /// <param name="value">What to write, or 0 for a transfer that writes nothing.</param>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>The byte or word that it read.</returns>
    public async Task<ushort> TransferSmbusAsync(
        SmbusTransfer transfer, byte command = 0, ushort value = 0, CancellationToken cancellationToken = default)
    {
        Engine.Ended ended = await _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.I2cTransfer(engine, Number, (uint)transfer, command, value, tag, out operation),
            cancellationToken).ConfigureAwait(false);
        return (ushort)ended.Value;
    }

    /// <summary>Waits until a client opens the pipe of this server end. Windows only.</summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task ConnectPipeAsync(
        CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.PipeConnect(engine, Number, tag, out operation),
            cancellationToken);
    }

    /// <summary>
    /// Disconnects the client of this server end. What it did not read is lost. Windows only.
    /// </summary>
    /// <param name="cancellationToken">
    /// Cancels the operation. The task ends once that has ended.
    /// </param>
    /// <returns>A task that ends with the operation.</returns>
    public Task DisconnectPipeAsync(
        CancellationToken cancellationToken = default)
    {
        return _engine.RunAsync(
            (EngineHandle engine, ulong tag, out ulong operation) =>
                Native.PipeDisconnect(engine, Number, tag, out operation),
            cancellationToken);
    }
}
