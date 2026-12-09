import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import { catalog, demoPackets, governanceCase } from '../fixtures/synthetic.mjs';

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

  const govVersion = 'candidate-15';
  const govCases = [
    governanceCase('gov-alpha', 'a'.repeat(32), govVersion),
    governanceCase('gov-beta', 'b'.repeat(32), govVersion),
    governanceCase('gov-gamma', 'c'.repeat(32), govVersion)
  ];
  for (const item of govCases) {
    run('open', item.name, write(`${item.name}.json`, JSON.stringify(item.config)));
    run('admit', item.name, write(`${item.name}.brl`, item.packet));
    assert.equal(run('seal', item.name).report.assessment.verdict, 'eligible');
  }
  const gov = (command, body) => run(command, write(`${command}-${body.unit}.json`, JSON.stringify(body)));
  const alpha = gov('bind-unit', { release: govVersion, unit: 'payments', case: 'gov-alpha' });
  const beta = gov('bind-unit', { release: govVersion, unit: 'ledger', case: 'gov-beta' });
  assert.equal(alpha.created, true);
  assert.equal(gov('bind-unit', { release: govVersion, unit: 'payments', case: 'gov-alpha' }).created, false);
  assert.throws(
    () => gov('bind-unit', { release: govVersion, unit: 'other', case: 'gov-alpha' }),
    /evidence-already-attributed/
  );
  const alphaReceipt = gov('approve-unit', { release: govVersion, unit: 'payments', approver: 'ada' });
  assert.equal(alphaReceipt.created, true);
  assert.equal(gov('approve-unit',
    { release: govVersion, unit: 'payments', approver: 'ada' }).created, false);
  gov('approve-unit', { release: govVersion, unit: 'ledger', approver: 'lin' });
  assert.equal(gov('publish-unit', { release: govVersion, unit: 'payments' }).created, true);
  gov('publish-unit', { release: govVersion, unit: 'ledger' });
  assert.equal(gov('publish-unit', { release: govVersion, unit: 'payments' }).created, false);
  gov('withdraw-unit', { release: govVersion, unit: 'payments', reason: '采集方撤回' });
  assert.throws(
    () => gov('approve-unit', { release: govVersion, unit: 'payments', approver: 'ada' }),
    /evidence-withdrawn/
  );
  const replaced = gov('replace-unit',
    { release: govVersion, unit: 'payments', case: 'gov-gamma', reason: '替代采集' });
  assert.equal(replaced.priorState, 'withdrawn');
  assert.throws(
    () => gov('publish-unit', { release: govVersion, unit: 'payments' }),
    /no-effective-approval/
  );
  const freshReceipt = gov('approve-unit',
    { release: govVersion, unit: 'payments', approver: 'ada' });
  assert.notEqual(freshReceipt.receipt, alphaReceipt.receipt);
  assert.throws(
    () => gov('publish-unit', { release: govVersion, unit: 'payments' }),
    /unit-already-published/
  );
  const rollbackView = run('rollback', govVersion);
  assert.deepEqual(rollbackView.live.map(row => row.unit), ['ledger']);
  assert.deepEqual(rollbackView.rollbacks.map(row => [row.unit, row.reason]),
    [['payments', 'evidence-replaced']]);
  assert.equal(rollbackView.rollbacks[0].liveSeal, alpha.seal);
  assert.equal(rollbackView.rollbacks[0].effectiveApproval, freshReceipt.receipt);
  const lineage = gov('lineage', { release: govVersion, unit: 'payments' });
  assert.deepEqual(lineage.events.map(row => row.event), ['bound', 'withdrawn', 'replaced']);
  assert.equal(lineage.published.approvalReceipt, alphaReceipt.receipt);
  assert.equal(lineage.approvals[0].trace, 'a'.repeat(32));
  const overview = run('units', govVersion);
  assert.deepEqual(overview.units.map(row => [row.unit, row.approval.effective, row.published]),
    [['ledger', true, true], ['payments', true, true]]);
  console.log(JSON.stringify(rollbackView));
  console.log(JSON.stringify(release));
} finally {
  rmSync(directory, { recursive: true, force: true });
}
