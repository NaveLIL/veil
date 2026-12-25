// Exercise the consumer APIs used by Expo SDK 53 and React Navigation. The
// lockfile overrides cross major versions for a few build-time dependencies.
import assert from 'node:assert/strict';
import { Buffer } from 'node:buffer';
import { mkdtemp, rmdir, unlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';

const app = createRequire(import.meta.url);
const dependency = (...names) => names.reduce(
  (parent, name) => createRequire(parent.resolve(name)), app,
);

test('Metro reads image metadata from memory and from a file', async (t) => {
  const metro = dependency('react-native', '@react-native/community-cli-plugin', 'metro/package.json');
  const { getAssetSize, getAssetData } = metro('./src/Assets.js');
  const png = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=', 'base64',
  );
  assert.deepEqual(getAssetSize('png', png, 'pixel.png'), { width: 1, height: 1 });
  assert.throws(() => getAssetSize('png', Buffer.alloc(0), 'empty.png'));
  assert.throws(() => getAssetSize('png', Buffer.from('invalid'), 'invalid.png'));
  const dir = await mkdtemp(path.join(tmpdir(), 'veil-metro-'));
  const file = path.join(dir, 'pixel.png');
  await writeFile(file, png);
  t.after(async () => { await unlink(file); await rmdir(dir); });
  const data = await getAssetData(file, 'pixel.png', [], 'android', '/assets');
  assert.equal(data.width, 1);
  assert.equal(data.height, 1);
});

test('React Navigation query parser can call its ESM decoder', () => {
  const navigation = dependency('@react-navigation/native', '@react-navigation/core');
  const query = navigation('query-string');
  const input = { route: 'Circle + Direct', name: 'Тест' };
  assert.deepEqual({ ...query.parse(query.stringify(input)) }, input);
  assert.equal(query.parse('id=first%26second').id, 'first&second');
});

test('SVG selectors and Expo CLI build helpers load with the locked versions', () => {
  const svg = dependency('react-native-svg');
  assert.equal(typeof svg('css-select').compile('g > path[fill]'), 'function');
  const cli = dependency('expo/package.json', '@expo/cli');
  assert.ok(cli('minimatch').minimatch('assets/icon.png', '**/*.png'));
  assert.equal(typeof cli('glob').globSync, 'function');
  assert.equal(typeof cli('tar').extract, 'function');
});
