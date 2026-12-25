/* eslint-disable @typescript-eslint/consistent-type-assertions -- the names come from a file */
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import {
  CharonError,
  type Checksum,
  type Cipher,
  type Compression,
  Engine,
  type Hash,
  type KeyDerivation,
  type KeyExchange,
  type Mac,
  type SealSuite,
  type SignatureScheme,
} from "../lib/index.ts";

type Result = Uint8Array | bigint | undefined;

function bytes(text = "-"): Uint8Array {
  return text === "-" ? new Uint8Array() : Uint8Array.from(Buffer.from(text, "hex"));
}

async function compute(engine: Engine, words: readonly string[]): Promise<Result> {
  const [name = "", algorithm = "", der, digits = "0", ...fields] = words;
  const [data, key, nonce] = [bytes(fields[0]), bytes(fields[1]), bytes(fields[2])];
  const [associated, info, signature] = [bytes(fields[3]), bytes(fields[4]), bytes(fields[5])];
  const id = algorithm
    .toLowerCase()
    .replaceAll("_", "-")
    .replace(/^hpke-/u, "");
  const count = Number(digits);
  const record = { der: der === "1" };
  switch (name) {
    case "encrypt":
      return engine.encrypt(id as Cipher, key, nonce, data, { associated });
    case "decrypt":
      return engine.decrypt(id as Cipher, key, nonce, data, { associated });
    case "hash":
      return engine.hash(id as Hash, data, { size: count });
    case "mac":
      return engine.mac(id as Mac, key, data);
    case "derive_key":
      return engine.deriveKey(id as KeyDerivation, key, count, { salt: nonce, info });
    case "sign":
      return engine.sign(id as SignatureScheme, key, data, record);
    case "verify":
      await engine.verify(id as SignatureScheme, key, data, signature, record);
      return new Uint8Array();
    case "exchange_key":
      return engine.exchangeKey(id as KeyExchange, key, data);
    case "seal":
      return engine.seal(id as SealSuite, key, data, { info, associated });
    case "unseal":
      return engine.unseal(id as SealSuite, key, data, { info, associated });
    case "compress":
      return engine.compress(id as Compression, data, { level: count });
    case "decompress":
      return engine.decompress(id as Compression, data, { most: count });
    case "checksum":
      return engine.checksum(id as Checksum, data, { seed: BigInt(digits) });
    default:
      return undefined;
  }
}

void test("computations give the results of other implementations", async () => {
  const list = await readFile(new URL("../../c/tests/vectors.txt", import.meta.url), "ascii");
  const lines = list.split(/\r?\n/u).filter((line) => line !== "" && !line.startsWith("#"));
  assert.ok(lines.length > 100);
  await using engine = new Engine();
  for (const line of lines) {
    const words = line.split(" ");
    const wanted = words.pop() ?? "";
    const label = words.slice(0, 2).join(" ");
    if (wanted === "!") {
      await assert.rejects(compute(engine, words), CharonError, label);
      continue;
    }
    const result = await compute(engine, words);
    if (wanted === "?") assert.ok(result instanceof Uint8Array && result.length > 0, label);
    else if (typeof result === "bigint") assert.equal(result, BigInt(`0x${wanted}`), label);
    else assert.deepEqual(result, bytes(wanted), label);
  }
});

void test("wrong numbers are refused", async () => {
  await using engine = new Engine();
  await assert.rejects(engine.checksum("crc32", bytes(), { seed: -1n }), CharonError);
  await assert.rejects(engine.hash("shake128", bytes(), { size: 65 }), CharonError);
});
