# Python quickstart

Needs Python 3.12 or later. The package is
[`charon-io`](https://pypi.org/project/charon-io/) and is imported as `charon`:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install charon-io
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
