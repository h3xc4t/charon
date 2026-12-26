import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { suite, test } from "node:test";

import { CharonError, Engine } from "../lib/index.ts";

const fails = async (kind: string, operation: Promise<unknown>): Promise<void> => {
  await assert.rejects(operation, (error) => error instanceof CharonError && error.code === kind);
};

/** Not every system and file system has each operation. */
const optional = async (operation: Promise<void>): Promise<boolean> => {
  try {
    await operation;
    return true;
  } catch (error) {
    assert.ok(error instanceof CharonError && error.code === "Unsupported", String(error));
    return false;
  }
};

const scratch = async (body: (directory: string) => Promise<void>): Promise<void> => {
  const directory = mkdtempSync(join(tmpdir(), "charon-node-"));
  try {
    await body(directory);
  } finally {
    rmSync(directory, { recursive: true });
  }
};

void suite("files", { timeout: 60_000 }, () => {
  void test("paths start at an open directory", async () => {
    await scratch(async (base) => {
      await using engine = new Engine();
      await using top = await engine.open(base);
      await engine.createDirectory(top.at("d"));
      const fresh = { write: true, create: true, exclusive: true };
      const file = await engine.open(top.at("a"), fresh);
      await fails("AlreadyExists", engine.open(top.at("a"), fresh));
      await fails("NotADirectory", engine.createDirectory(file.at("b")));
      await file.truncate(12);
      await fails("InvalidInput", file.truncate(-1));
      await file.sync({ dataOnly: true });
      await file.sync();
      const found = await engine.stat(top.at("a"));
      assert.equal(found.size, 12);
      assert.equal(found.kind, "file");
      assert.ok(found.modifiedNs !== undefined && found.modifiedNs > 0n);
      await file.close();

      await engine.rename(top.at("a"), top.at("b"));
      await engine.link(top.at("b"), top.at("c"));
      if (process.platform !== "win32") {
        await engine.symlink("b", top.at("s"));
        const link = await engine.stat(top.at("s"), { followSymlinks: false });
        assert.equal(link.kind, "symlink");
        await engine.removeFile(top.at("s"));
      }
      await engine.removeFile(top.at("b"));
      await engine.removeFile(top.at("c"));
      await engine.removeDirectory(top.at("d"));
      await fails("NotFound", engine.stat(top.at("b")));
      assert.deepEqual(readdirSync(base), []);
    });
  });

  void test("locks, attributes and space", async () => {
    await scratch(async (base) => {
      const path = join(base, "file");
      await using engine = new Engine();
      await using one = await engine.open(path, { read: true, write: true, create: true });
      await using two = await engine.open(path, { read: true, write: true });
      await one.lock({ wait: false });
      await fails("WouldBlock", two.lock({ shared: true, wait: false }));
      await one.unlock();
      await two.lock({ shared: true, wait: false });

      await optional(one.syncRange({}, ["write"]));
      await optional(one.advise("random"));
      await optional(one.allocate({ size: 4096 }, "reserveKeepSize"));
      // @ts-expect-error -- JavaScript can pass any name
      await fails("InvalidInput", one.allocate({ size: 4096 }, "wrong"));
      const value = Uint8Array.of(1, 2, 3);
      const name = "user.charon";
      if (await optional(one.setAttribute(name, value))) {
        assert.deepEqual([...(await one.getAttribute(name, 16))], [1, 2, 3]);
        assert.deepEqual([...(await engine.getAttribute(path, name, 16))], [1, 2, 3]);
        const again = engine.setAttribute(path, name, value, { mode: "create" });
        await fails("AlreadyExists", again);
      }
    });
  });

  void test("vectored", async () => {
    await scratch(async (directory) => {
      await using engine = new Engine();
      const file = await engine.open(join(directory, "file"), {
        read: true,
        write: true,
        create: true,
      });
      const bytes = (text: string): Uint8Array => new TextEncoder().encode(text);
      assert.equal(await file.writeVectored([bytes("one"), bytes("two")], { offset: 0 }), 6);
      const parts = await file.readVectored([4, 9, 1], { offset: 0 });
      assert.deepEqual(
        parts.map((part) => new TextDecoder().decode(part)),
        ["onet", "wo", ""],
      );
      const many = Array.from({ length: 17 }, () => bytes("x"));
      await fails("InvalidInput", file.writeVectored(many, { offset: 0 }));
      await fails("InvalidInput", file.readVectored([], { offset: 0 }));

      assert.equal(file.directAlignment(), undefined);
      const copy = file.copyRange(file, 3, { sourceOffset: 0, offset: 10 });
      if (engine.supports("CopyFileRange")) assert.equal(await copy, 3);
      else await fails("Unsupported", copy);
      assert.equal(await file.transfer(file, 3, { sourceOffset: 0, offset: 10 }), 3);
      await fails("InvalidInput", file.transfer(file, 3));
      await file.close();
      assert.throws(() => file.directAlignment(), { code: "BadDescriptor" });
    });
  });

  void test("sockets", async () => {
    await using engine = new Engine();
    await using listener = await engine.socket("ipv6", { reuseAddress: true, ipv6Only: true });
    await listener.bind({ family: "ipv6", address: "::1", port: 0 });
    await listener.listen(8);
    const address = listener.localAddress();
    assert.ok(address?.family === "ipv6" && address.address === "::1" && address.port !== 0);
    await using client = await engine.socket("ipv6", { noDelay: true });
    assert.throws(() => client.peerAddress(), { code: "NotConnected" });
    await client.connect(address);
    await using server = await listener.accept();
    assert.deepEqual(server.peerAddress(), client.localAddress());

    const hello = new TextEncoder().encode("hello");
    const sent = engine.supports("Send") ? client.send(hello) : client.file.write(hello);
    assert.equal(await sent, 5);
    if (engine.supports("PollReady")) assert.ok((await server.file.poll(["read"])).has("read"));
    assert.deepEqual(await server.receive(100), hello);
    await client.shutdown("send");
    assert.equal((await server.receive(100)).length, 0);

    const controller = new AbortController();
    const waiting = listener.accept(controller);
    controller.abort();
    await fails("Canceled", waiting);
    await fails("InvalidInput", client.connect({ family: "unix", path: "a".repeat(109) }));
    await fails("InvalidInput", client.connect({ family: "ipv4", address: "::1", port: 1 }));
    await fails("InvalidInput", client.connect({ family: "ipv4", address: "one", port: 1 }));
  });

  void test("datagrams, names and options", async () => {
    await using engine = new Engine({ quirks: ["dnsMayBlock"] });
    const [found] = await engine.resolve("127.0.0.1", { family: "ipv4" });
    assert.ok(found !== undefined);
    assert.deepEqual(found, { family: "ipv4", address: "127.0.0.1", port: 0 });
    await using stream = await engine.socket("ipv4");
    await stream.setOption("ttl", 9);
    await stream.setOption("receiveLow", 2n);
    await fails("InvalidInput", stream.setOption("receiveLow", -1n));
    await fails("InvalidInput", stream.setOptionName("congestion", ""));
    if (process.platform === "linux") await stream.setOptionName("congestion", "cubic");
    else await fails("Unsupported", stream.setOptionName("tcpStack", "freebsd"));
    await stream.setOption("linger", "off");
    await fails("InvalidInput", stream.setOption("ttl", 256));

    await using set = await engine.socket("ipv4", { settings: { noDelay: 1, keepAliveCount: 4n } });
    assert.ok(set.localAddress() !== undefined);
    const device = engine.socket("ipv4", { settings: { device: "lo" } });
    if (process.platform === "linux") await (await device).close();
    else await fails("Unsupported", device);
    await fails("InvalidInput", engine.socket("ipv4", { settings: { multicastTtl: 256 } }));
    await fails("InvalidInput", engine.socket("ipv4", { settings: { device: "" } }));
    for (const address of ["10.1.2.3", "a", ""]) {
      await fails("InvalidInput", engine.socket("ipv4", { multicastGroup: { address } }));
    }
    const multicastGroup = { address: "239.1.2.3", interface: 0x7f000001 };
    await using member = await engine.socket("ipv4", { kind: "datagram", multicastGroup });
    assert.ok(member.localAddress() !== undefined);

    const linux = process.platform === "linux";
    await using receiver = await engine.socket("ipv4", {
      kind: "datagram",
      settings: {
        reportHopLimit: 1,
        reportTrafficClass: 1,
        reportTimestamp: 1,
        reportDestination: 1,
      },
    });
    await receiver.bind({ family: "ipv4", address: "127.0.0.1", port: 0 });
    await using sender = await engine.socket("ipv4", {
      kind: "datagram",
      settings: linux ? { ttl: 9, transmitReports: 1 } : { ttl: 9 },
    });
    const hello = new TextEncoder().encode("hello");
    await sender.sendMessage(hello, receiver.localAddress(), { source: "127.0.0.1" });
    const message = await receiver.receiveFrom(9);
    assert.deepEqual(message.data, hello);
    const { timestamp = 0n, interface: index, ...details } = message.details;
    assert.ok(timestamp > 1_700_000_000_000_000_000n && index > 0);
    assert.deepEqual(details, {
      hopLimit: 9,
      trafficClass: 0,
      destination: { family: "ipv4", address: "127.0.0.1", port: 0 },
      segmentSize: 0,
      incomplete: false,
      undivided: false,
    });
    if (linux) {
      const report = await sender.receiveTransmitReport();
      assert.ok(report?.id === 0 && report.time > 1_700_000_000_000_000_000n);
    } else {
      await fails("Unsupported", sender.receiveTransmitReport());
    }
    for (const wrong of [{ interface: 1 }, { source: "one" }, { segmentSize: 65536 }]) {
      await fails("InvalidInput", sender.sendMessage(new Uint8Array(), undefined, wrong));
    }

    await using socket = await engine.socket("ipv4", { kind: "datagram" });
    await socket.bind(found);
    const own = socket.localAddress();
    assert.ok(own !== undefined);
    await socket.sendTo(new TextEncoder().encode("hello"), own);
    const got = await socket.receiveFrom(2);
    assert.deepEqual(got, {
      data: new TextEncoder().encode("he"),
      sender: own,
      truncated: true,
      details: { interface: 0, segmentSize: 0, incomplete: false, undivided: false },
    });
    await fails(
      "InvalidInput",
      socket.sendTo(new Uint8Array(), { family: "ipv4", address: "one", port: 1 }),
    );
    await socket.connect(own);
    await socket.sendTo(new Uint8Array());
    assert.equal((await socket.receiveFrom(2)).data.length, 0);
  });

  void test("zero-copy sends", async () => {
    await using engine = new Engine({ quirks: ["copyZeroCopySend"] });
    await using socket = await engine.socket("ipv4", { kind: "datagram" });
    await socket.bind({ family: "ipv4", address: "127.0.0.1", port: 0 });
    const own = socket.localAddress();
    assert.ok(own !== undefined);
    const bytes = new TextEncoder().encode("hello");
    await socket.sendToZeroCopy(bytes, own);
    assert.deepEqual((await socket.receiveFrom(9)).data, bytes);
    await socket.connect(own);
    await socket.sendToZeroCopy(bytes);
    assert.deepEqual((await socket.receiveFrom(9)).data, bytes);
    assert.equal(await socket.sendZeroCopy(bytes), 5);
    assert.deepEqual((await socket.receiveFrom(9)).data, bytes);
  });

  void test("a failed transfer tells what is lost", async () => {
    await scratch(async (directory) => {
      const path = join(directory, "file");
      writeFileSync(path, "");
      await using engine = new Engine({ quirks: ["poolMayWait"] });
      await using file = await engine.open(path, { read: true });
      await using pipe = await engine.pipe();
      const gone = new TextEncoder().encode("gone");
      assert.equal(await pipe.writer.write(gone), 4);
      const error: unknown = await file.transfer(pipe.reader, 4, { offset: 0 }).then(
        () => null,
        (reason: unknown) => reason,
      );
      assert.ok(error instanceof CharonError, String(error));
      assert.equal(error.transferred, 0);
      // A system that moves the bytes itself refuses before it takes them.
      if (error.effect === "none") {
        assert.equal(error.lost, 0);
        assert.deepEqual(await pipe.reader.read(9), gone);
      } else {
        assert.deepEqual([error.effect, error.lost], ["partialLoss", 4]);
      }
    });
  });

  void test("pipes", async () => {
    await using engine = new Engine({ capacity: 4, quirks: ["poolMayWait"] });
    for (let turn = 0; turn < 200; turn++) {
      const controller = new AbortController();
      const making = engine.pipe(controller);
      if (turn % 2 === 0) await new Promise(setImmediate);
      controller.abort();
      try {
        await (await making).close();
      } catch (error) {
        assert.ok(error instanceof CharonError && error.code === "Canceled", String(error));
      }
    }
    await using one = await engine.pipe();
    await using two = await engine.pipe();
    await fails("Busy", engine.pipe());
    const bytes = new TextEncoder().encode("pipe");
    assert.equal(await one.writer.write(bytes), 4);
    if (engine.supports("Splice")) {
      assert.equal(await two.writer.tee(one.reader, 100), 4);
      assert.equal(await two.writer.splice(one.reader, 100), 4);
      assert.equal(new TextDecoder().decode(await two.reader.read(100)), "pipepipe");
    } else {
      await fails("Unsupported", two.writer.tee(one.reader, 100));
      assert.deepEqual(await one.reader.read(100), bytes);
    }
    await one.writer.close();

    // Closing reaches the writer although the reader may be busy, and that ends the read.
    await one.close();
    const busy = await engine.pipe();
    const reading = busy.reader.read(1);
    // With io_uring, a file that is in use can be closed.
    await busy.close().catch((error: unknown) => {
      assert.ok(error instanceof CharonError && error.code === "Busy", String(error));
    });
    assert.equal((await reading).length, 0);
    await busy.close();
  });

  void test("an aborted open gives its place back", async () => {
    await using engine = new Engine({ capacity: 1 });
    for (let turn = 0; turn < 200; turn++) {
      const controller = new AbortController();
      const opening = engine.open(tmpdir(), controller);
      if (turn % 2 === 0) await new Promise(setImmediate);
      controller.abort();
      try {
        await (await opening).close();
      } catch (error) {
        assert.ok(error instanceof CharonError && error.code === "Canceled", String(error));
      }
    }
    await (await engine.open(tmpdir())).close();
  });
});
