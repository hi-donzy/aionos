import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { stripTypeScriptTypes } from "node:module";

const __dirname = dirname(fileURLToPath(import.meta.url));
const outDir = resolve(__dirname, "dist");
mkdirSync(outDir, { recursive: true });

const tsSource = readFileSync(resolve(__dirname, "mini-agent.ts"), "utf8");
const jsOutput = stripTypeScriptTypes(tsSource, { mode: "strip" });
writeFileSync(resolve(outDir, "mini-agent.mjs"), jsOutput, "utf8");
console.log(`[agent/build] Emitted ${resolve(outDir, "mini-agent.mjs")}`);
