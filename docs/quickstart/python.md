# Python quickstart

Needs Python 3.12 or later. The package will be published as `charon-io` and
is imported as `charon`. Until then, [build it](README.md#build-the-packages)
(`python`) and install the wheel:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install "$CHARON"/bindings/target/packages/charon_io-*.whl
```

Put this in `hello.py`:

```python
import asyncio
from datetime import timedelta

import charon


async def main() -> None:
    async with charon.Engine() as engine:
        with engine.open("notes.txt", "read", "write", "create", "truncate") as file:
            await file.write(b"hello from charon\n", offset=0)
            print((await file.read(64, offset=0)).decode(), end="")

        # A timeout cancels the operation, as for any other awaitable.
        try:
            async with asyncio.timeout(0.1):
                await engine.sleep(timedelta(minutes=1))
        except TimeoutError:
            print("canceled after 100 ms")


asyncio.run(main())
```

```sh
python3 hello.py
```

Without `asyncio`, call `result()` instead of `await`:
`file.read(64, offset=0).result()`.

Next: the [Python binding](../../bindings/python/README.md).
