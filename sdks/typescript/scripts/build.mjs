import { execFileSync } from "node:child_process";
import { mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = join(packageRoot, "dist");
const tscPath = require.resolve("typescript/bin/tsc");

function runTsc(config) {
  execFileSync(process.execPath, [tscPath, "-p", join(packageRoot, config)], {
    cwd: packageRoot,
    stdio: "inherit",
  });
}

function rewriteDeclarationImports(directory) {
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) {
      rewriteDeclarationImports(path);
      continue;
    }
    if (!entry.endsWith(".d.ts")) {
      continue;
    }
    const source = readFileSync(path, "utf8");
    const rewritten = source.replace(
      /(\b(?:from|import)\s*\(?\s*["'])(\.{1,2}\/[^"']*)\.ts(["'])/g,
      "$1$2.js$3",
    );
    if (rewritten !== source) {
      writeFileSync(path, rewritten);
    }
  }
}

rmSync(distDir, { recursive: true, force: true });

runTsc("tsconfig.esm.json");
runTsc("tsconfig.cjs.json");

mkdirSync(join(distDir, "esm"), { recursive: true });
mkdirSync(join(distDir, "cjs"), { recursive: true });
writeFileSync(
  join(distDir, "esm", "package.json"),
  `${JSON.stringify({ type: "module" }, null, 2)}\n`,
);
writeFileSync(
  join(distDir, "cjs", "package.json"),
  `${JSON.stringify({ type: "commonjs" }, null, 2)}\n`,
);

rewriteDeclarationImports(join(distDir, "esm"));
rewriteDeclarationImports(join(distDir, "cjs"));
