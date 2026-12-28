// Builds the native module and puts it into `native`.

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";

import { system } from "./lib/system.ts";

const names: Partial<Record<NodeJS.Platform, string>> = {
  darwin: "libcharon_node.dylib",
  win32: "charon_node.dll",
};
const root = import.meta.dirname;
execFileSync("cargo", ["build", "--release"], { cwd: root, stdio: "inherit" });
const target = process.env["CARGO_TARGET_DIR"] ?? join(root, "target");
mkdirSync(join(root, "native"), { recursive: true });
copyFileSync(
  join(target, "release", names[process.platform] ?? "libcharon_node.so"),
  join(root, "native", `${system}.node`),
);
