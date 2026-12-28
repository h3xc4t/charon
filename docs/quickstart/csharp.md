# C# quickstart

Needs .NET 10 or later. The package will be published as `Charon.IO`, after
the first release. Until then, [build it](README.md#build-the-packages)
(`csharp`) and add it from the directory:

```sh
dotnet new console --name hello && cd hello
dotnet nuget add source "$CHARON/bindings/target/packages" --name charon
dotnet add package Charon.IO --version 0.1.1
```

Put this in `Program.cs`:

```csharp
using System.Text;
using Charon;

await using Engine engine = new();
OpenModes modes = OpenModes.Read | OpenModes.Write | OpenModes.Create | OpenModes.Truncate;
using (CharonFile file = engine.Open("notes.txt", modes))
{
    await file.WriteAsync(Encoding.UTF8.GetBytes("hello from charon\n"), offset: 0);
    byte[] buffer = new byte[64];
    int length = await file.ReadAsync(buffer, offset: 0);
    Console.Write(Encoding.UTF8.GetString(buffer, 0, length));
}

// A CancellationToken cancels its operation.
using CancellationTokenSource source = new(TimeSpan.FromMilliseconds(100));
try
{
    await engine.SleepAsync(TimeSpan.FromMinutes(1), source.Token);
}
catch (OperationCanceledException)
{
    Console.WriteLine("canceled after 100 ms");
}
```

```sh
dotnet run
```

`dotnet nuget remove source charon` removes the directory again.

Next: the [C# binding](../../bindings/csharp/README.md).
