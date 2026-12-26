import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { suite, test } from "node:test";
import { Worker } from "node:worker_threads";

import { CharonError, Engine } from "../lib/index.ts";

const HOUR = 3_600_000;
const text = (data: Uint8Array): string => new TextDecoder().decode(data);
const bytes = (data: string): Uint8Array => new TextEncoder().encode(data);
const code = (kind: string) => (error: unknown) => {
  assert.ok(error instanceof CharonError);
  assert.equal(error.code, kind);
  return true;
};

void suite("engine", { timeout: 60_000 }, () => {
  void test("files", async () => {
    const directory = mkdtempSync(join(tmpdir(), "charon-node-"));
    try {
      const path = join(directory, "file");
      await using engine = new Engine();
      assert.equal(engine.supports("Read"), true);
      assert.throws(() => engine.supports("read"), code("NotFound"));
      await assert.rejects(engine.open(path), (error) => {
        assert.ok(error instanceof CharonError && error.code === "NotFound");
        return error.osCode !== 0;
      });
      await using file = await engine.open(path, { read: true, write: true, create: true });
      const input = bytes("carried across");
      const written = file.write(input, { offset: 0 });
      // The binding has copied it.
      input.fill(0);
      assert.equal(await written, 14);
      assert.equal(text(await file.read(100, { offset: 8 })), "across");
      assert.equal((await file.read(100, { offset: 1000 })).length, 0);
      assert.equal(await file.write(new Uint8Array(), { offset: 0 }), 0);
      for (const offset of [-1, 0.5, Number.NaN, 2 ** 53]) {
        await assert.rejects(file.read(1, { offset }), code("InvalidInput"));
      }
      await assert.rejects(file.read(2 ** 32), code("InvalidInput"));
      await file.close();
      await assert.rejects(file.read(1, { offset: 0 }), code("BadDescriptor"));
    } finally {
      rmSync(directory, { recursive: true });
    }
  });

  void test("a signal cancels", async () => {
    await using engine = new Engine({ capacity: 1 });
    const reason = new Error("enough");
    await assert.rejects(engine.sleep(HOUR, { signal: AbortSignal.abort(reason) }), {
      code: "Canceled",
      cause: reason,
    });
    for (let turn = 0; turn < 100; turn++) {
      const controller = new AbortController();
      const { signal } = controller;
      const sleeping = engine.sleep(HOUR, { signal });
      if (turn % 2 === 0) await new Promise(setImmediate);
      controller.abort(reason);
      await assert.rejects(sleeping, { code: "Canceled", cause: reason, effect: "none" });
      // Its place is free again.
      await engine.sleep(0, { signal: AbortSignal.timeout(HOUR) });
    }
  });

  void test("a signal races with the end", async () => {
    await using engine = new Engine({ capacity: 1 });
    for (let turn = 0; turn < 200; turn++) {
      const controller = new AbortController();
      const sleeping = engine.sleep(turn / 1000, controller);
      const ended = sleeping.then(
        () => undefined,
        (error: unknown) => error,
      );
      if (turn % 2 === 0) await new Promise(setImmediate);
      controller.abort();
      const error = await ended;
      if (error !== undefined) assert.ok(code("Canceled")(error));
      // Its place is free again.
      await engine.sleep(0);
    }
  });

  void test("limits", async () => {
    await using engine = new Engine({ capacity: 1 });
    const controller = new AbortController();
    const sleeping = engine.sleep(HOUR, controller);
    await assert.rejects(engine.sleep(0), code("Busy"));
    controller.abort();
    await assert.rejects(sleeping, code("Canceled"));
    await assert.rejects(engine.sleep(-1), code("InvalidInput"));
    await assert.rejects(engine.sleep(Number.NaN), code("InvalidInput"));
    assert.throws(() => new Engine({ capacity: 0 }), code("InvalidInput"));
    assert.throws(() => new Engine({ capacity: -1 }), code("InvalidInput"));
  });

  void test("settings", async () => {
    await using engine = new Engine({
      quirks: ["dnsMayBlock", "poolMayWait"],
      backends: ["linuxEpoll", "darwinKqueue", "bsdKqueue", "winIocp"],
      ringEntries: 8,
      elasticWorkers: 2,
      elasticIdleMs: 1,
      releaseGraceMs: 1,
    });
    // Only the workers and io_uring can open a file.
    await assert.rejects(engine.open("."), code("Unsupported"));
    // @ts-expect-error -- JavaScript can pass any name
    assert.throws(() => new Engine({ quirks: ["dns_may_block"] }), code("InvalidInput"));
    // @ts-expect-error -- as above
    assert.throws(() => new Engine({ backends: ["none"] }), code("InvalidInput"));
  });

  void test("close ends what runs", async () => {
    const engine = new Engine();
    const sleeping = assert.rejects(engine.sleep(Number.POSITIVE_INFINITY), code("Canceled"));
    await Promise.all([engine.close(), engine.close(), sleeping]);
    await engine.close();
    await assert.rejects(engine.sleep(0), CharonError);
    await assert.rejects(engine.open(import.meta.filename), code("Closed"));
  });

  void test("an operation keeps its engine and the process", () => {
    const program = `
      import { Engine } from ${JSON.stringify(new URL("../lib/index.ts", import.meta.url).href)};
      const sleeping = new Engine().sleep(100).then(() => console.log("slept"));
      globalThis.gc();
      new Engine();
      await sleeping;
    `;
    const options = { encoding: "utf8", timeout: 20_000 } as const;
    const flags = ["--expose-gc", "--input-type=module", "-e", program];
    assert.equal(execFileSync(process.execPath, flags, options), "slept\n");
  });

  void test("a worker may end with work in flight", async () => {
    const url = new URL("worker.ts", import.meta.url);
    for (let turn = 0; turn < 20; turn++) {
      const worker = new Worker(url, { workerData: turn % 2 === 0 });
      await new Promise((resolve) => worker.once("message", resolve));
      await worker.terminate();
    }
  });

  void test("the process may exit with work in flight", () => {
    const program = `
      import { Engine } from ${JSON.stringify(new URL("../lib/index.ts", import.meta.url).href)};
      void new Engine().sleep(${HOUR});
      setTimeout(() => process.exit(7), 20);
    `;
    const flags = ["--input-type=module", "-e", program];
    const ended = spawnSync(process.execPath, flags, { timeout: 20_000, encoding: "utf8" });
    assert.deepEqual([ended.status, ended.stderr], [7, ""]);
  });

  void test("the types of the native module match its source", () => {
    const read = (name: string): string => readFileSync(new URL(name, import.meta.url), "utf8");
    const source = read("../src/lib.rs");
    const types = read("../lib/native.ts");
    const effects = [...source.matchAll(/\("(\w+)", (?:0|moved|transferred)/g)];
    assert.ok(effects.length > 5);
    for (const [, effect] of effects) assert.ok(types.includes(`"${effect ?? ""}"`));
  });
});
