import { parentPort, workerData } from "node:worker_threads";

import { Engine } from "../lib/index.ts";

const engine = new Engine();
void engine.sleep(3_600_000);
if (workerData === true) {
  // Completions that arrive while the worker ends.
  const again = (): void => void engine.sleep(0).then(again);
  for (let count = 0; count < 50; count++) again();
}
parentPort?.postMessage("started");
