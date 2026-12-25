import assert from "node:assert/strict";
import { rm } from "node:fs/promises";
import { suite, test } from "node:test";

import { Engine, type Socket } from "../lib/index.ts";

const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);

function start(): Engine {
  return new Engine({ quirks: ["recvHandlesLateCloexec", "unixPathConnectMayBlock"] });
}

async function pair(engine: Engine): Promise<[Socket, Socket]> {
  // A relative path, because the system limits its length.
  const address = { family: "unix", path: "passing.socket" } as const;
  await rm(address.path, { force: true });
  await using listener = await engine.socket("unix");
  const client = await engine.socket("unix");
  await listener.bind(address);
  await listener.listen();
  await client.connect(address);
  await rm(address.path);
  return [client, await listener.accept()];
}

const skip = process.platform === "win32" && "Windows refuses it";

void suite("passing files", { timeout: 60_000, skip }, () => {
  void test("files and sockets arrive", async () => {
    await using engine = start();
    const [client, server] = await pair(engine);
    const pipe = await engine.pipe();
    await client.sendFiles([pipe.writer, client.file], 200);
    await pipe.writer.close();
    const received = await server.receiveFiles();
    assert.equal(received?.marker, 200);
    const [writer, copy] = received.files;
    assert.ok(writer !== undefined && copy !== undefined && received.files.length === 2);
    assert.equal(await writer.write(bytes("hello")), 5);
    assert.deepEqual(await pipe.reader.read(9), bytes("hello"));
    const socket = engine.asSocket(copy);
    await socket.shutdown("send");
    await socket.close();
    assert.equal((await server.receive(9)).length, 0);
    await writer.close();
    assert.equal((await pipe.reader.read(9)).length, 0);
    assert.equal(await server.receiveFiles(), undefined);
  });

  void test("more files than allowed are refused, and a signal ends the wait", async () => {
    await using engine = start();
    const [client, server] = await pair(engine);
    await client.sendFiles([client.file, client.file]);
    await assert.rejects(server.receiveFiles(1), { code: "LimitReached" });
    await assert.rejects(client.sendFiles([]), { code: "InvalidInput" });
    await assert.rejects(client.sendFiles([client.file], 256), { code: "InvalidInput" });
    await assert.rejects(server.receiveFiles(17), { code: "InvalidInput" });
    const signal = AbortSignal.timeout(5);
    await assert.rejects(server.receiveFiles(16, { signal }), { code: "Canceled" });
  });
});
