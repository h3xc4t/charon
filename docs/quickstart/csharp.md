# C# quickstart

Needs .NET 10 or later. The package is
[`Charon.IO`](https://www.nuget.org/packages/Charon.IO):

```sh
dotnet new console --name hello && cd hello
dotnet add package Charon.IO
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

Next: the [C# binding](../../bindings/csharp/README.md).
