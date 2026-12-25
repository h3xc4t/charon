import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { Engine, type File } from "../lib/index.ts";

const text = (data: string): Uint8Array => new TextEncoder().encode(data);

async function withFile(use: (engine: Engine, file: File, path: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), "charon-"));
  try {
    const path = join(directory, "file");
    await using engine = new Engine();
    await using file = await engine.open(path, { read: true, write: true, create: true });
    await use(engine, file, path);
  } finally {
    await rm(directory, { recursive: true });
  }
}

void test("a chain runs in order", async () => {
  await withFile(async (engine, file) => {
    const [first, later, , read] = await engine.chain(() => [
      file.write(text("first"), { offset: 0 }),
      file.write(text("later"), { offset: 0 }),
      file.sync(),
      file.read(10, { offset: 0 }),
    ]);
    assert.deepEqual([first, later], [5, 5]);
    assert.equal(new TextDecoder().decode(read), "later");
  });
});

void test("a failure ends the later operations", async () => {
  await withFile(async (engine, file, path) => {
    await using reader = await engine.open(path);
    const started: Promise<unknown>[] = [];
    const chain = engine.chain(() => {
      started.push(reader.write(text("no"), { offset: 0 }));
      started.push(file.write(text("no"), { offset: 0 }));
      return started;
    });
    await assert.rejects(chain, (error: { code: string }) => error.code !== "Canceled");
    await assert.rejects(started[1] ?? Promise.resolve(), { code: "Canceled" });
    assert.equal((await readFile(path)).length, 0);
  });
});

void test("a refused chain starts nothing", async () => {
  await withFile(async (engine, file, path) => {
    const write = () => file.write(text("no"), { offset: 0 });
    await assert.rejects(
      engine.chain(() => [write(), engine.pipe()]),
      { code: "Unsupported" },
    );
    // A bad argument starts nothing, so the write must not start alone.
    await assert.rejects(
      engine.chain(() => [write(), file.read(-1)]),
      { code: "InvalidInput" },
    );
    let lost: Promise<unknown> | undefined;
    await assert.rejects(
      engine.chain(() => {
        lost = write();
        throw new RangeError();
      }),
      RangeError,
    );
    await assert.rejects(lost ?? Promise.resolve(), { code: "Canceled" });
    assert.equal((await readFile(path)).length, 0);
    assert.equal(await file.write(text("yes"), { offset: 0 }), 3);
  });
});

void test("an operation of a chain can be canceled", async () => {
  await withFile(async (engine, file) => {
    const stop = new AbortController();
    const chain = engine.chain(() => [
      engine.sleep(3_600_000, { signal: stop.signal }),
      file.write(text("no"), { offset: 0 }),
    ]);
    stop.abort();
    await assert.rejects(chain, { code: "Canceled" });
  });
});

void test("a deadline bounds one operation", async () => {
  await using engine = new Engine();
  let deadline: Promise<void> | undefined;
  const chain = engine.chain(() => [engine.sleep(3_600_000), (deadline = engine.deadline(5))]);
  const bounded = engine.supports("LinkTimeout");
  await assert.rejects(chain, { code: bounded ? "Canceled" : "Unsupported" });
  if (bounded) await deadline;
});
