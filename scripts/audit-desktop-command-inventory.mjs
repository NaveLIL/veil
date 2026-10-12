#!/usr/bin/env node
// Source inventory, not evidence that a registered command succeeds at runtime.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const workspace = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(path.join(workspace, 'veil-mobile/package.json'));
const ts = require('typescript');
const git = (...args) => execFileSync('git', args, {
  cwd: workspace, encoding: 'utf8', windowsHide: true,
});
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const nativeFile = 'veil-desktop/src-tauri/src/lib.rs';
const nativeBytes = fs.readFileSync(path.join(workspace, nativeFile));
const native = nativeBytes.toString('utf8');
const start = native.indexOf('tauri::generate_handler![');
const end = native.indexOf('])', start);
if (start < 0 || end < 0) throw new Error('Native command registry not found');
const registry = [...native.slice(start, end).matchAll(/^\s*([a-z_][a-z_0-9:]*)\s*,?\s*$/gm)]
  .map(match => ({
    registered: match[1], command: match[1].split('::').at(-1),
    line: native.slice(0, start + match.index).split('\n').length,
  }));
const commands = new Set(registry.map(row => row.command));
if (!registry.length || commands.size !== registry.length) {
  throw new Error('Empty or ambiguous native command registry');
}
const files = git('ls-files', '--', 'veil-desktop/src').split(/\r?\n/)
  .filter(file => /\.tsx?$/.test(file)
    && !/(\/(?:test|__tests__|visual)\/|\.(?:test|spec|d)\.tsx?$)/.test(file));
const calls = [], hashes = {};
for (const file of files) {
  const bytes = fs.readFileSync(path.join(workspace, file));
  hashes[file] = hash(bytes);
  const ast = ts.createSourceFile(file, bytes.toString('utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  function visit(node) {
    if (ts.isCallExpression(node)) {
      for (const arg of node.arguments) {
        if (ts.isStringLiteral(arg) && commands.has(arg.text)) {
          calls.push({
            command: arg.text, source: file,
            line: ast.getLineAndCharacterOfPosition(node.getStart(ast)).line + 1,
            callee: node.expression.getText(ast),
          });
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(ast);
}
hashes[nativeFile] = hash(nativeBytes);
const receipt = {
  schema: 'veil.desktop-public-command-source-inventory.v1',
  generatedAt: new Date().toISOString(), baseCommit: git('rev-parse', 'HEAD').trim(),
  scope: 'registered Tauri commands and literal call candidates in all tracked non-test/non-visual desktop TS/TSX production sources',
  limitations: [
    'Registration alone is not a user feature',
    'Literal call candidates require manual source trace; local-only UI and dynamic command names may need separate inspection',
    'No device/native execution, crypto assessment or supported-version compatibility claim',
  ],
  files: hashes,
  registry: registry.map(row => ({ ...row, calls: calls.filter(call => call.command === row.command) })),
};
const [mode, filename, ...extra] = process.argv.slice(2);
if (extra.length || (mode && (!['--check', '--output'].includes(mode) || !filename))) {
  throw new Error('Usage: node scripts/audit-desktop-command-inventory.mjs [--check receipt.json | --output new-receipt.json]');
}
if (mode === '--check') {
  const recorded = JSON.parse(fs.readFileSync(path.resolve(workspace, filename), 'utf8'));
  // Timestamp is not a source invariant. Verify all scoped bytes and call locations.
  for (const field of ['schema', 'baseCommit', 'scope', 'limitations', 'files', 'registry']) {
    if (JSON.stringify(recorded[field]) !== JSON.stringify(receipt[field])) {
      throw new Error(`Desktop inventory is stale or inconsistent: ${field}`);
    }
  }
} else if (mode === '--output') {
  const destination = path.resolve(workspace, filename);
  const relative = path.relative(workspace, destination);
  if (!relative || relative.startsWith('..') || path.isAbsolute(relative)) {
    throw new Error('Receipt destination must be inside the workspace');
  }
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  fs.writeFileSync(destination, JSON.stringify(receipt, null, 2) + '\n', { flag: 'wx' });
} else {
  process.stdout.write(JSON.stringify(receipt, null, 2) + '\n');
}
if (mode) console.log(JSON.stringify({
  verified: mode === '--check', sourceFiles: files.length, registered: registry.length,
  callCandidates: calls.length,
  withoutLiteralCandidates: receipt.registry.filter(row => !row.calls.length).map(row => row.command),
}));
