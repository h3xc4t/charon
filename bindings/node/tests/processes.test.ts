import assert from "node:assert/strict";
import { realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { CharonError, Engine } from "../lib/index.ts";

const WINDOWS = process.platform === "win32";
const KILLED = WINDOWS ? { code: 1 } : { signal: 9 };
// Windows reads and writes a pipe only with this quirk.
const OPTIONS = WINDOWS ? { quirks: ["poolMayWait"] as const } : {};
const REPORT = `
let input = "";
process.stdin.on("data", (data) => (input += data)).on("end", () => {
  console.log(JSON.stringify([process.argv.slice(1), process.env.CHARON_TEST, process.cwd(), input]));
  process.exitCode = 7;
});`;

const kind =
  (name: string) =>
  (error: unknown): boolean =>
    error instanceof CharonError && error.code === name;

void test("a child gets what it is given", { timeout: 20_000 }, async () => {
  await using engine = new Engine(OPTIONS);
  await using to = await engine.pipe();
  await using back = await engine.pipe();
  const directory = realpathSync(tmpdir());
  const child = await engine.spawn(process.execPath, ["-e", REPORT, "--", "", "two words", "é"], {
    environment: { CHARON_TEST: "a=b" },
    inheritEnvironment: true,
    directory,
    stdin: to.reader,
    stdout: back.writer,
    stderr: back.writer,
  });
  assert.notEqual(child.pid, process.pid);
  await assert.rejects(to.reader.close(), kind("BadDescriptor"));
  await to.writer.write(new TextEncoder().encode("hello"));
  await to.writer.close();
  let report = "";
  for (;;) {
    const part = await back.reader.read(4096);
    if (part.length === 0) break;
    report += new TextDecoder().decode(part);
  }
  assert.deepEqual(JSON.parse(report), [["", "two words", "é"], "a=b", directory, "hello"]);
  assert.deepEqual(await child.wait({ observe: true }), { code: 7 });
  assert.deepEqual(await child.wait(), { code: 7 });
  await assert.rejects(child.kill(), kind("BadDescriptor"));
});

void test("a child can be ended after some time", { timeout: 20_000 }, async () => {
  await using engine = new Engine(OPTIONS);
  await using pipe = await engine.pipe();
  const child = await engine.spawn(process.execPath, ["-e", REPORT], {
    inheritEnvironment: true,
    stdin: pipe.reader,
  });
  const stop = new AbortController();
  const waiting = child.wait({ signal: stop.signal });
  await assert.rejects(child.kill(), kind("Busy"));
  const canceled = assert.rejects(waiting, kind("Canceled"));
  stop.abort();
  // It is not necessary to wait for the end of the first wait.
  await child.kill();
  await canceled;
  assert.deepEqual(await child.wait(), KILLED);
});

void test("refusals of child processes", { timeout: 20_000 }, async () => {
  await using engine = new Engine(OPTIONS);
  const missing = join(tmpdir(), "no such program");
  await assert.rejects(engine.spawn(missing), kind("NotFound"));
  await assert.rejects(engine.spawn(missing, ["\0"]), kind("InvalidInput"));
  const environment = { "a=b": "" };
  await assert.rejects(engine.spawn(missing, [], { environment }), kind("InvalidInput"));
  await using pipe = await engine.pipe();
  const child = await engine.spawn(process.execPath, ["-e", REPORT], {
    inheritEnvironment: true,
    stdin: pipe.reader,
  });
  if (WINDOWS) {
    await child.release();
  } else {
    await child.signal("terminate");
    assert.deepEqual(await child.wait(), { signal: 15 });
  }
});
