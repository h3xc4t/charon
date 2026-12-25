import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CharonError, Engine, type File } from "../lib/index.ts";

const withFile = async (body: (engine: Engine, file: File) => Promise<void>): Promise<void> => {
  const directory = mkdtempSync(join(tmpdir(), "charon-node-"));
  try {
    await using engine = new Engine();
    const path = join(directory, "file");
    await using file = await engine.open(path, { read: true, write: true, create: true });
    await body(engine, file);
  } finally {
    rmSync(directory, { recursive: true });
  }
};

const isInvalid = (error: unknown): boolean =>
  error instanceof CharonError && error.code === "InvalidInput";

void test("a change of a file ends a watch", async () => {
  await withFile(async (engine, file) => {
    const watch = file.watch(["write", "delete"]);
    if (!engine.supports("WatchVnode")) {
      await assert.rejects(watch, { code: "Unsupported" });
      return;
    }
    await file.write(new TextEncoder().encode("new"), { offset: 0 });
    assert.deepEqual(await watch, new Set(["write"]));
  });
});

void test("a file is no device", async () => {
  await withFile(async (_, file) => {
    await assert.rejects(file.configureSerial({ baud: 9600 }), CharonError);
    await assert.rejects(file.discardSerial(["received", "unsent"]), CharonError);
    await assert.rejects(file.setExclusive(true), CharonError);
    await assert.rejects(file.drainSerial(), CharonError);
    await assert.rejects(file.waitSerial(["cts"]), CharonError);
    await assert.rejects(file.waitFence(), CharonError);
    await assert.rejects(file.i2cFunctions(), CharonError);
    await assert.rejects(file.selectI2c(8), CharonError);
    await assert.rejects(file.transferSmbus("readByte", 1), CharonError);
    await assert.rejects(file.transferSmbus("sendByte", 0, 256), isInvalid);
    await assert.rejects(file.transferSmbus("readWord", 1, 1), isInvalid);
    await assert.rejects(file.configureSerial({ baud: 9600, dataBits: 4 }), isInvalid);
  });
});

void test("a terminal is configured", { skip: process.platform !== "linux" }, async () => {
  await using engine = new Engine({ quirks: ["poolMayWait"] });
  await using file = await engine.open("/dev/ptmx", { read: true, write: true });
  await file.configureSerial({ baud: 19200, stopBits: 2, flow: "software" });
  await file.discardSerial(["received", "unsent"]);
  await file.setExclusive(true);
  await file.setExclusive(false);
  await file.drainSerial();
});
