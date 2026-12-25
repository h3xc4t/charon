import assert from "node:assert/strict";
import { suite, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";

import { type Address, Engine, type Socket } from "../lib/index.ts";

async function listen(engine: Engine): Promise<[Socket, Address]> {
  const listener = await engine.socket("ipv4", { reuseAddress: true });
  await listener.bind({ family: "ipv4", address: "127.0.0.1", port: 0 });
  await listener.listen(64);
  const address = listener.localAddress();
  assert.ok(address !== undefined);
  return [listener, address];
}

async function connect(engine: Engine, address: Address): Promise<Socket> {
  const client = await engine.socket("ipv4");
  await client.connect(address);
  return client;
}

async function writeAll(socket: Socket, data: Uint8Array): Promise<void> {
  let rest = data;
  while (rest.length > 0) rest = rest.subarray(await socket.file.write(rest));
  await socket.shutdown("send");
}

void suite("streams", { timeout: 60_000 }, () => {
  void test("they give all items in order", async () => {
    await using engine = new Engine({ streamBuffers: 8, streamBufferSize: 1024 });
    const [listener, address] = await listen(engine);
    // More than wait for the loop.
    const clients: Socket[] = [];
    for (let count = 0; count < 40; count++) clients.push(await connect(engine, address));
    const servers: Socket[] = [];
    for await (const server of listener.acceptStream()) {
      servers.push(server);
      if (servers.length === clients.length) break;
    }
    // Nothing uses it any more.
    await listener.close();

    const [client] = clients;
    assert.ok(client !== undefined);
    const own = client.localAddress();
    const server = servers.find((socket) => {
      const peer = socket.peerAddress();
      return peer?.family === "ipv4" && own?.family === "ipv4" && peer.port === own.port;
    });
    assert.ok(server !== undefined);
    const sent = Uint8Array.from({ length: 200_000 }, (_, index) => index % 251);
    const writing = writeAll(client, sent);
    const parts: Uint8Array[] = [];
    let length = 0;
    for await (const part of server.receiveStream()) {
      parts.push(part);
      length += part.length;
      if (length % 5 === 0) await delay(1);
    }
    await writing;
    assert.ok(Buffer.concat(parts).equals(sent));
  });

  void test("a signal and the end of the engine end them", async () => {
    const engine = new Engine({ streamBuffers: 8 });
    const pipe = await engine.pipe();
    assert.equal(await pipe.writer.write(new TextEncoder().encode("pipe")), 4);
    const controller = new AbortController();
    const reason = new Error("enough");
    const found: string[] = [];
    await assert.rejects(
      async () => {
        for await (const part of pipe.reader.readStream(controller)) {
          found.push(new TextDecoder().decode(part));
          controller.abort(reason);
        }
      },
      { code: "Canceled", cause: reason },
    );
    assert.deepEqual(found, ["pipe"]);
    await assert.rejects(pipe.reader.readStream(controller).next(), { code: "Canceled" });

    const waiting = assert.rejects(pipe.reader.readStream().next(), { code: "Canceled" });
    await engine.close();
    await waiting;
    await assert.rejects(pipe.reader.readStream().next(), { code: "Closed" });
  });

  void test("leaving the loop closes what arrived", async () => {
    await using engine = new Engine();
    const [listener, address] = await listen(engine);
    const clients: Socket[] = [];
    for (let count = 0; count < 4; count++) clients.push(await connect(engine, address));
    for await (const server of listener.acceptStream()) {
      await server.close();
      // The others arrive.
      await delay(20);
      break;
    }
    await assert.rejects(listener.receiveStream().next(), { code: "InvalidInput" });
    await listener.close();
    for (const client of clients) assert.equal((await client.receive(1)).length, 0);
  });
});
