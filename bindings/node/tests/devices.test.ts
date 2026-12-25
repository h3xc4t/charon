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

// The module is built without `charon_hazmat`.
void test("commands run by their numbers", async () => {
  const getFlags = 3;
  const isUnsupported = { code: "Unsupported" };
  await withFile(async (_, file) => {
    if (process.platform === "win32") {
      await assert.rejects(file.fcntl(getFlags), isUnsupported);
    } else {
      const flags = await file.fcntl(getFlags);
      assert.equal(flags & 3, 2);
      const again = await file.unsafeFcntl(getFlags);
      assert.deepEqual(again, { value: flags, memory: new Uint8Array() });
      await assert.rejects(file.fcntl(getFlags, 1), isInvalid);
    }
    const linux = process.platform === "linux";
    if (linux || process.platform === "darwin") {
      // F_GETLK, and in struct flock the place of l_type with F_RDLCK, which becomes F_UNLCK.
      const kind = linux ? 0 : 20;
      const lock = new Uint8Array(32);
      lock[kind] = linux ? 0 : 1;
      const { memory } = await file.unsafeFcntl(linux ? 5 : 7, lock);
      assert.equal(memory.length, lock.length);
      assert.equal(memory[kind], 2);
    }
    await assert.rejects(file.fcntl(0x8000_0000), isInvalid);
    const bytes = Uint8Array.of(1, 2);
    for (const argument of [undefined, -1, bytes]) {
      await assert.rejects(file.unsafeIoctl(0, argument), isUnsupported);
    }
    await assert.rejects(file.unsafeUringCommand(0, new Uint8Array(16), bytes), isUnsupported);
    await assert.rejects(file.unsafeUringCommand(0, bytes), isInvalid);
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
