# Node quickstart

Needs Node 24 or later. The package is
[`charon-io`](https://www.npmjs.com/package/charon-io):

```sh
npm init -y && npm pkg set type=module
npm install charon-io
```

Put this in `hello.js`:

```js
import { Engine } from "charon-io";

await using engine = new Engine();
{
  const modes = { read: true, write: true, create: true, truncate: true };
  await using file = await engine.open("notes.txt", modes);
  await file.write(new TextEncoder().encode("hello from charon\n"), { offset: 0 });
  process.stdout.write(await file.read(64, { offset: 0 }));
}

// An AbortSignal cancels its operation.
try {
  await engine.sleep(60_000, { signal: AbortSignal.timeout(100) });
} catch (error) {
  if (error.code !== "Canceled") throw error;
  console.log("canceled after 100 ms");
}
```

```sh
node hello.js
```

The package has types for TypeScript 5.9 and later.

Next: the [Node binding](../../bindings/node/README.md).
