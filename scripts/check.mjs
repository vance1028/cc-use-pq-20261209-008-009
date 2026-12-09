import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';

const manifest = JSON.parse(readFileSync(new URL('../package.json', import.meta.url)));
const lock = JSON.parse(readFileSync(new URL('../package-lock.json', import.meta.url)));
assert.equal(lock.lockfileVersion, 3);
assert.equal(lock.name, manifest.name);
assert.equal(lock.version, manifest.version);
assert.deepEqual(lock.packages[''].engines, manifest.engines);

const roots = ['bin', 'lib', 'scripts', 'tests'];
let checked = 0;
for (const root of roots) {
  for (const entry of readdirSync(root, { recursive: true, withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.endsWith('.mjs')) {
      continue;
    }
    const result = spawnSync(process.execPath, ['--check', resolve(entry.parentPath, entry.name)],
      { stdio: 'inherit' });
    if (result.error) {
      throw result.error;
    }
    assert.equal(result.status, 0, `语法检查失败 ${entry.name}`);
    checked += 1;
  }
}
assert.ok(checked >= roots.length);
console.log(`已检查 ${checked} 个 JavaScript 文件及运行时锁定记录`);
