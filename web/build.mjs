import { mkdirSync, readFileSync, writeFileSync, copyFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripTypeScriptTypes } from "node:module";

const __dirname = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(__dirname, "../internal/ui/dist");
mkdirSync(outDir, { recursive: true });

for (const name of ["contract", "ring_crypto", "app"]) {
  const srcPath = resolve(__dirname, "src", `${name}.ts`);
  const tsSource = readFileSync(srcPath, "utf8");
  const jsOutput = stripTypeScriptTypes(tsSource, { mode: "strip" });
  writeFileSync(resolve(outDir, `${name}.js`), jsOutput, "utf8");
}

copyFileSync(resolve(__dirname, "index.html"), resolve(outDir, "index.html"));
console.log(`[web/build] Emitted embedded assets into ${outDir}`);
