using System.Text;

namespace Charon;

/// <summary>A program to start. The child gets only what is named here.</summary>
/// <param name="program">A path, which is not looked up in <c>PATH</c>.</param>
/// <param name="arguments">Those after the name of the program itself.</param>
public sealed class Command(string program, params IEnumerable<string> arguments)
{
    /// <summary>The path of the program.</summary>
    public string Program { get; } = program;

    /// <summary>The arguments after the name of the program itself.</summary>
    public IReadOnlyList<string> Arguments { get; } = [.. arguments];

    /// <summary>The variables of the child.</summary>
    public IReadOnlyDictionary<string, string> Environment { get; init; } =
        new Dictionary<string, string>();

    /// <summary>Gives the child the variables of this process too.</summary>
    public bool InheritEnvironment { get; init; }

    /// <summary>
    /// Where the child starts, for which the program's path must not be relative. Null means the
    /// directory of this process.
    /// </summary>
    public string? Directory { get; init; }

    /// <summary>
    /// The standard input, or null for the null device. The engine closes the three files here once
    /// the operation has started. <see cref="Engine.CreatePipeAsync"/> makes some.
    /// </summary>
    public CharonFile? StandardInput { get; init; }

    /// <summary>The standard output, or null for the null device.</summary>
    public CharonFile? StandardOutput { get; init; }

    /// <summary>
    /// The standard error, which may be the file of <see cref="StandardOutput"/>, or null.
    /// </summary>
    public CharonFile? StandardError { get; init; }

    /// <summary>Each text with a zero byte after it.</summary>
    internal static byte[] Block(IEnumerable<string> texts)
    {
        StringBuilder all = new();
        foreach (string text in texts)
        {
            if (text.Contains('\0', StringComparison.Ordinal))
            {
                throw new ArgumentException("A text has a zero character.", nameof(texts));
            }

            _ = all.Append(text).Append('\0');
        }

        return Encoding.UTF8.GetBytes(all.ToString());
    }

    internal IEnumerable<string> Variables()
    {
        foreach ((string name, string value) in Environment)
        {
            // Windows has names that start with it.
            if (name.AsSpan().LastIndexOf('=') > 0)
            {
                throw new ArgumentException($"The name of a variable has '=': {name}");
            }

            yield return $"{name}={value}";
        }
    }
}
