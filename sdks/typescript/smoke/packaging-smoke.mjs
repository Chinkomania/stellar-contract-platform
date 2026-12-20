import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const packageJson = JSON.parse(
  readFileSync(join(packageRoot, "package.json"), "utf8"),
);

const errorClasses = [
  "ObservatoryError",
  "ApiError",
  "TimeoutError",
  "AbortError",
  "TransportError",
  "DecodeError",
  "ConfigError",
];

function assertPublicSurface(api) {
  assert.equal(typeof api.ObservatoryClient, "function");
  for (const name of errorClasses) {
    assert.equal(typeof api[name], "function", `${name} should be exported`);
  }

  const apiError = new api.ApiError(429, "rate_limited", "slow down");
  assert.ok(apiError instanceof api.ObservatoryError);
  assert.ok(apiError instanceof Error);
  assert.equal(apiError.status, 429);
  assert.equal(apiError.code, "rate_limited");
  assert.equal(apiError.message, "slow down");

  assert.ok(new api.ConfigError("bad") instanceof api.ObservatoryError);
  const client = new api.ObservatoryClient({
    baseUrl: "http://127.0.0.1:8080/",
  });
  assert.equal(client.baseUrl, "http://127.0.0.1:8080");
}

function collectDeclarations(directory) {
  const declarations = [];
  for (const entry of readdirSync(directory)) {
    const path = join(directory, entry);
    if (statSync(path).isDirectory()) {
      declarations.push(...collectDeclarations(path));
    } else if (entry.endsWith(".d.ts")) {
      declarations.push(path);
    }
  }
  return declarations;
}

test("ESM import loads the public client and error classes", async () => {
  const api = await import("@stellar-observatory/client");
  assertPublicSurface(api);
});

test("CommonJS require loads the public client and error classes", () => {
  const api = require("@stellar-observatory/client");
  assertPublicSurface(api);
});

test("deep imports are not part of the public API", async () => {
  for (const specifier of [
    "@stellar-observatory/client/src/index.ts",
    "@stellar-observatory/client/dist/cjs/index.js",
    "@stellar-observatory/client/dist/esm/index.js",
  ]) {
    assert.throws(
      () => require(specifier),
      (error) => error?.code === "ERR_PACKAGE_PATH_NOT_EXPORTED",
      `require(${specifier}) should be rejected`,
    );
    await assert.rejects(
      import(specifier),
      (error) => error?.code === "ERR_PACKAGE_PATH_NOT_EXPORTED",
      `import(${specifier}) should be rejected`,
    );
  }
});

test("both builds ship ESM and CommonJS declarations", () => {
  for (const file of [
    "dist/esm/index.js",
    "dist/esm/index.d.ts",
    "dist/esm/package.json",
    "dist/cjs/index.js",
    "dist/cjs/index.d.ts",
    "dist/cjs/package.json",
  ]) {
    assert.ok(existsSync(join(packageRoot, file)), `${file} should be built`);
  }
  assert.deepEqual(
    JSON.parse(readFileSync(join(packageRoot, "dist/esm/package.json"), "utf8")),
    { type: "module" },
  );
  assert.deepEqual(
    JSON.parse(readFileSync(join(packageRoot, "dist/cjs/package.json"), "utf8")),
    { type: "commonjs" },
  );

  for (const format of ["esm", "cjs"]) {
    const declarations = collectDeclarations(
      join(packageRoot, "dist", format),
    );
    assert.ok(declarations.length > 0);
    for (const declaration of declarations) {
      const text = readFileSync(declaration, "utf8");
      assert.doesNotMatch(
        text,
        /\b(?:from|import)\s*\(?\s*["']\.{1,2}\/[^"']*\.ts["']/,
        `${declaration} should not reference TypeScript sources`,
      );
    }
  }
});

function npmInvocation() {
  if (process.env.npm_execpath) {
    return { command: process.execPath, prefix: [process.env.npm_execpath] };
  }
  if (process.platform === "win32") {
    const npmCli = join(
      dirname(process.execPath),
      "node_modules",
      "npm",
      "bin",
      "npm-cli.js",
    );
    if (existsSync(npmCli)) {
      return { command: process.execPath, prefix: [npmCli] };
    }
  }
  return { command: "npm", prefix: [] };
}

test("tarball contains only intended files and no runtime dependencies", () => {
  const { command, prefix } = npmInvocation();
  const output = execFileSync(
    command,
    [...prefix, "pack", "--dry-run", "--json", "--ignore-scripts"],
    {
      cwd: packageRoot,
      encoding: "utf8",
      windowsHide: true,
    },
  );
  const [tarball] = JSON.parse(output);
  const paths = tarball.files.map((file) => file.path.replaceAll("\\", "/"));

  for (const path of paths) {
    assert.ok(
      path === "package.json" ||
        path === "README.md" ||
        path === "LICENSE" ||
        path.startsWith("dist/"),
      `unexpected tarball entry: ${path}`,
    );
  }
  for (const required of [
    "package.json",
    "README.md",
    "dist/esm/index.js",
    "dist/esm/index.d.ts",
    "dist/cjs/index.js",
    "dist/cjs/index.d.ts",
  ]) {
    assert.ok(paths.includes(required), `tarball should include ${required}`);
  }
  for (const path of paths) {
    assert.ok(!path.startsWith("src/"), "source files should not be packed");
    assert.ok(!path.startsWith("test/"), "tests should not be packed");
  }

  assert.equal(packageJson.dependencies, undefined);
  assert.equal(packageJson.peerDependencies, undefined);
  assert.equal(packageJson.optionalDependencies, undefined);
});
