import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { catalog, demoPackets } from '../fixtures/synthetic.mjs';

const directory = mkdtempSync(join(tmpdir(), 'boreal-'));
const bin = fileURLToPath(new URL('../bin/boreal.mjs', import.meta.url));
function write(name, body) {
  const path = join(directory, name);
  writeFileSync(path, body);
  return path;
}
function run(...args) {
  const child = spawnSync(process.execPath, [bin, '--db', join(directory, 'release.sqlite'), ...args], {
    encoding: 'utf8', maxBuffer: 2 * 1024 * 1024
  });
  if (child.error) {
    throw child.error;
  }
  assert.equal(child.status, 0, child.stderr);
  return JSON.parse(child.stdout);
}

try {
  const registered = run('catalog', write('catalog.json', JSON.stringify(catalog)));
  const evidences = new Map();
  for (const demo of demoPackets()) {
    const config = write(`${demo.name}.json`, JSON.stringify(demo.config));
    const opened = run('open', demo.name, config);
    assert.equal(opened.catalog, registered.digest);
    const later = write(`${demo.name}-2.brl`, demo.parts[1]);
    const earlier = write(`${demo.name}-1.brl`, demo.parts[0]);
    const pending = run('admit', demo.name, later);
    assert.equal(pending.through, 0);
    assert.equal(pending.pendingPackets, 1);
    assert.equal(run('at', demo.name, pending.range.first).state, 'pending');
    const completed = run('admit', demo.name, earlier);
    assert.equal(completed.complete, true);
    const sealed = run('seal', demo.name);
    assert.equal(run('verify', demo.name).digest, sealed.digest);
    assert.equal(run('admit', demo.name, later).status, 'duplicate');
    const report = sealed.report;
    evidences.set(demo.name, report);
    console.log(JSON.stringify({
      case: demo.name, through: report.through, seal: sealed.digest,
      verdict: report.assessment.verdict, counts: report.assessment.operations[0],
      losses: report.replay.losses, issues: report.replay.issues
    }));
  }
  const migrated = evidences.get('migration');
  assert.deepEqual(migrated.replay.calls.map(row => row.mode), ['legacy', 'pqc']);
  assert.equal(migrated.assessment.verdict, 'eligible');
  const related = run('at', 'migration', '6');
  assert.deepEqual(related.calls.map(row => [row.start, row.end, row.mode]), [[7, 8, 'pqc']]);
  assert.equal(related.calls[0].mapPacket, related.packet);
  assert.equal(evidences.get('fallback').assessment.verdict, 'blocked');
  assert.equal(evidences.get('fallback').assessment.operations[0].fallback, 2);
  assert.equal(evidences.get('loss').assessment.verdict, 'blocked');
  assert.equal(evidences.get('loss').replay.calls[0].status, 'abandoned');
  assert.equal(run('at', 'loss', '5').state, 'declared-lost');
  assert.equal(run('at', 'loss', '14').state, 'after-terminal');
  const release = run('release', 'candidate-14');
  assert.deepEqual(release.cases.map(item => [item.name, item.verdict]), [
    ['fallback', 'blocked'], ['loss', 'blocked'], ['migration', 'eligible']
  ]);
  const bundle = run('bundle', 'migration');
  const bundlePath = write('migration-bundle.json', JSON.stringify(bundle));
  const verifier = spawnSync(process.execPath, [bin, 'check-bundle', bundlePath, bundle.seal],
    { encoding: 'utf8' });
  assert.equal(verifier.status, 0, verifier.stderr);
  assert.equal(JSON.parse(verifier.stdout).seal, bundle.seal);
  const delta = run('compare', 'fallback', 'migration');
  assert.equal(delta.comparable, true);
  assert.equal(delta.operations[0].change.fallback, -1);
  assert.equal(run('compare', 'migration', 'loss').comparable, false);
  console.log(JSON.stringify(release));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
