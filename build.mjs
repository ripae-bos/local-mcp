// Strips the types from each source file into dist/, the files npm publishes. Tests are not published.
import { chmod, mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { stripTypeScriptTypes } from "node:module";
import path from "node:path";

const folders = ["contracts","local-mcp","reason"];
const bins = ["local-mcp/bin.js","local-mcp/bin.js","local-mcp/cli.js"];
await rm("dist", { recursive: true, force: true });
for (const folder of folders) {
  for (const name of await readdir(folder)) {
    if (!name.endsWith(".ts") || name.endsWith(".test.ts")) continue;
    const code = stripTypeScriptTypes(await readFile(path.join(folder, name), "utf8"), { mode: "strip" });
    const out = path.join("dist", folder, name.replace(/\.ts$/, ".js"));
    await mkdir(path.dirname(out), { recursive: true });
    await writeFile(out, code.replace(/(\bfrom\s*|\bimport\s*\(?\s*)"(\.[^"]+)\.ts"/g, '$1"$2.js"'));
  }
}
for (const bin of bins) await chmod(path.join("dist", bin), 0o755);
console.log("built dist/");
