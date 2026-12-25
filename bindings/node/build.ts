// Builds the native module and puts it next to package.json.

import { execFileSync } from "node:child_process";
import { copyFileSync } from "node:fs";
import { join } from "node:path";

const names: Partial<Record<NodeJS.Platform, string>> = {
  darwin: "libcharon_node.dylib",
  win32: "charon_node.dll",
};
const root = import.meta.dirname;
execFileSync("cargo", ["build", "--release"], { cwd: root, stdio: "inherit" });
const target = process.env["CARGO_TARGET_DIR"] ?? join(root, "target");
copyFileSync(
  join(target, "release", names[process.platform] ?? "libcharon_node.so"),
  join(root, "charon.node"),
);
