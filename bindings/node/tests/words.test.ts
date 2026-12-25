import assert from "node:assert/strict";
import { platform } from "node:os";
import { test } from "node:test";

import { Engine, Word } from "../lib/index.ts";

void test("a wake ends a wait", async () => {
  const word = new Word(0xffff_ffff);
  assert.equal(word.add(3), 0xffff_ffff);
  assert.equal(word.value, 2);
  assert.throws(() => (word.value = -1), { code: "InvalidInput" });
  await using engine = new Engine({ quirks: ["poolMayWait"] });
  await assert.rejects(engine.waitWord(word, 7), { code: "WouldBlock" });
  assert.equal(await engine.wakeWord(word, 5), 0);
  const wait = engine.waitWord(word, 2);
  // The wait begins at some time.
  while ((await engine.wakeWord(word)) === 0);
  await wait;
  word.value = 9;
  assert.equal(word.value, 9);
});

void test("other systems have no named pipes", { skip: platform() === "win32" }, async () => {
  await using engine = new Engine();
  assert.throws(() => engine.pipeServer(String.raw`\\.\pipe\charon-node`), { code: "Unsupported" });
});
