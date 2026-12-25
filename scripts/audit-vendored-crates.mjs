#!/usr/bin/env node
// Cargo Audit skips path packages. Query their upstream identities separately,
// without resolving a different dependency graph or rewriting Cargo.lock.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const thirdParty = join(root, "third_party");
const metadata = JSON.parse(execFileSync("cargo", [
  "metadata", "--locked", "--format-version", "1",
], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }));

const members = new Set(metadata.workspace_members);
const local = metadata.packages.filter(p => !p.source && !members.has(p.id));
const expected = new Set(readdirSync(thirdParty).filter(name =>
  existsSync(join(thirdParty, name, "Cargo.toml"))));
const args = ["audit", "--no-fetch", "--deny", "warnings", "--file", "-"];
const lock = ["version = 4"];
for (const pkg of local) {
  const id = `${pkg.name}-${pkg.version}`;
  const dir = dirname(pkg.manifest_path);
  if (dir !== join(thirdParty, id) || !expected.delete(id)) {
    throw new Error(`Unexpected local dependency: ${pkg.manifest_path}`);
  }
  if (id === "lru-0.16.4") {
    // The workspace tests this precise backport in the same job. Fail closed
    // if it changes until the exception has been reviewed again.
    const source = readFileSync(join(dir, "src/lib.rs"), "utf8").replaceAll("\r\n", "\n");
    const hash = createHash("sha256").update(source).digest("hex");
    if (hash !== "0ae5671a491b024f55d976988214c8762306ba5d3d71ac6365401e4e5e5525a4") {
      throw new Error("Review the lru backport before applying RUSTSEC-2026-0253");
    }
    args.push("--ignore", "RUSTSEC-2026-0253");
  }
  console.log("Checking upstream", id);
  lock.push(`[[package]]
name = ${JSON.stringify(pkg.name)}
version = ${JSON.stringify(pkg.version)}
source = "registry+https://github.com/rust-lang/crates.io-index"`);
}
if (!local.length || expected.size) {
  throw new Error(`Incomplete vendored inventory: ${[...expected].join(", ")}`);
}
execFileSync("cargo", args, {
  cwd: root, input: lock.join("\n\n") + "\n", stdio: ["pipe", "inherit", "inherit"],
});
