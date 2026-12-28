// The name of this system in the file name of its native module. `../build.ts` uses it too.

function musl(): boolean {
  if (process.platform !== "linux") return false;
  const report = process.report.getReport() as {
    header?: { glibcVersionRuntime?: string };
  };
  return report.header?.glibcVersionRuntime === undefined;
}

export const system = `${process.platform}${musl() ? "-musl" : ""}-${process.arch}`;
