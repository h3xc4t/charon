using Charon.Interop;

namespace Charon;

/// <summary>
/// A number that operations wait on. It belongs to no engine: any thread may use it, and the
/// operations of several engines may wait on it.
/// </summary>
public sealed class Word : IDisposable
{
    /// <summary>Creates a word with this value.</summary>
    /// <param name="value">The value.</param>
    public Word(uint value)
    {
        CharonException.ThrowIfRefused(Native.WordNew(value, out WordHandle handle));
        Handle = handle;
    }

    internal WordHandle Handle { get; }

    /// <summary>
    /// The number. Changing it wakes nobody: call <see cref="Engine.WakeWordAsync"/> after it.
    /// </summary>
    public uint Value
    {
        get
        {
            CharonException.ThrowIfRefused(Native.WordLoad(Handle, out uint value));
            return value;
        }
        set => CharonException.ThrowIfRefused(Native.WordStore(Handle, value));
    }

    /// <summary>Adds in one step. After the largest number comes 0. This wakes nobody.</summary>
    /// <param name="number">What to add.</param>
    /// <returns>What the number was before.</returns>
    public uint Add(uint number)
    {
        CharonException.ThrowIfRefused(Native.WordAdd(Handle, number, out uint before));
        return before;
    }

    /// <summary>
    /// Releases the word. Operations that wait on it go on, but nobody can wake them any more.
    /// </summary>
    public void Dispose() => Handle.Dispose();
}
