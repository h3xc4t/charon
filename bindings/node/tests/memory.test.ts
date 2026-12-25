import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CharonError, Engine } from "../lib/index.ts";

const GRANULE = 65536;
const refused = (error: unknown): boolean =>
  error instanceof CharonError && error.code === "InvalidInput";
const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes);

void test("granules hold memory and files", { timeout: 60_000 }, async () => {
  const base = mkdtempSync(join(tmpdir(), "charon-node-"));
  try {
    await using engine = new Engine({
      quirks: ["lazyCommit", "decommitMayLoseGranules", "mapMayLoseGranules"],
    });
    assert.throws(() => engine.reserve(3, 1), refused);
    const memory = engine.reserve(GRANULE, 2);
    const data = new TextEncoder().encode("memory");
    await assert.rejects(memory.write(0, data), refused);
    await memory.commit(0, 2);
    assert.equal(await memory.write(0, data), 6);
    assert.equal(text(await memory.read(0, 8)), "memory\0\0");
    await memory.advise(0, "willNeed");

    const file = await engine.open(join(base, "file"), {
      read: true,
      write: true,
      create: true,
    });
    assert.equal(await memory.writeFile(0, 6, file, { offset: 0 }), 6);
    assert.equal(await memory.readFile(1, file, { offset: 0 }), 6);
    assert.equal(text(await memory.read(1, 6)), "memory");

    await file.truncate(GRANULE);
    const mapped = engine.reserve(GRANULE, 1, { files: true });
    await mapped.map(file, 0, 0);
    await assert.rejects(mapped.read(0, 6), refused);
    assert.equal(await mapped.writeFile(0, 6, file, { offset: GRANULE }), 6);
    await mapped.unmap(0);
    assert.equal(text(await file.read(9, { offset: GRANULE })), "memory");
    await file.close();

    await memory.decommit(0, 2);
    await assert.rejects(memory.read(0, 1), refused);
  } finally {
    rmSync(base, { recursive: true });
  }
});
