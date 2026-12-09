import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { Casebook } from '../lib/casebook/service.mjs';
import { GovernanceService } from '../lib/governance/service.mjs';
import { GovernanceStore } from '../lib/governance/store.mjs';
import { encodePacket } from '../lib/trace/wire.mjs';
import {
  begin, catalog, end, enter, leave, mapping, migrationEvents, stop
} from '../fixtures/synthetic.mjs';

const release = 'candidate-14';

function open(t) {
  const store = new GovernanceStore(':memory:');
  t.after(() => store.close());
  return { store, api: new Casebook(store), gov: new GovernanceService(store) };
}

function buildSealedCase(api, name, traceId, events = migrationEvents()) {
  const registered = api.registerCatalog(catalog);
  api.open(name, {
    trace: traceId, release, catalog: registered.digest,
    policy: {
      version: 1, name: 'candidate-policy',
      operations: [
        { name: 'sign', acceptedModes: ['hybrid', 'pqc'], minimum: 1, maxFallback: 1, maxErrors: 0 }
      ]
    }
  });
  api.admit(name, encodePacket(traceId, events));
  const sealed = api.seal(name);
  return { name, trace: traceId, seal: sealed.digest, verdict: sealed.report.assessment.verdict };
}

function bindInput(unit, caseName, version = release) {
  return { release: version, unit, case: caseName };
}

test('封存证据只能归属一个业务单元，跨单元采信被拒绝且幂等重放', t => {
  const { api, gov } = open(t);
  const first = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const bound = gov.bind(bindInput('unit-alpha', first.name));
  assert.equal(bound.created, true);
  assert.equal(bound.state, 'active');
  const again = gov.bind(bindInput('unit-alpha', first.name));
  assert.equal(again.created, false);
  assert.equal(again.seal, first.seal);
  assert.throws(() => gov.bind(bindInput('unit-beta', first.name)),
    { code: 'evidence-already-attributed' });
  assert.throws(() => gov.bind({ release: 'other-99', unit: 'unit-gamma', case: first.name }),
    { code: 'release-mismatch' });
});

test('撤回或替换后，旧封存仍不能被其他单元采信', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const caseB = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  gov.replace({ release, unit: 'unit-alpha', case: caseB.name });
  assert.throws(() => gov.bind(bindInput('unit-beta', caseA.name)),
    { code: 'evidence-already-attributed' });
  gov.withdraw({ release, unit: 'unit-alpha' });
  assert.throws(() => gov.bind(bindInput('unit-beta', caseB.name)),
    { code: 'evidence-already-attributed' });
  const caseC = buildSealedCase(api, 'case-c', 'c'.repeat(32));
  assert.throws(() => gov.bind(bindInput('unit-alpha', caseC.name)),
    { code: 'unit-already-bound' });
});

test('未封存或判定阻塞的证据不能绑定或批准', t => {
  const { api, gov } = open(t);
  api.registerCatalog(catalog);
  const registered = api.registerCatalog(catalog);
  api.open('open-case', {
    trace: '4'.repeat(32), release, catalog: registered.digest,
    policy: { version: 1, name: 'p', operations: [
      { name: 'sign', acceptedModes: ['pqc'], minimum: 1, maxFallback: 0, maxErrors: 0 }] }
  });
  assert.throws(() => gov.bind(bindInput('u1', 'open-case')), { code: 'case-open' });
  const blockedEvents = [
    begin(1, { pid: 21, generation: 1 }), mapping(2, 'a'.repeat(16).padStart(32, 'a')),
    enter(3), leave(4), stop(5), end(6)
  ];
  const blocked = buildSealedCase(api, 'blocked-case', '5'.repeat(32), blockedEvents);
  assert.equal(blocked.verdict, 'blocked');
  gov.bind(bindInput('u2', blocked.name));
  assert.throws(() => gov.approve({ release, unit: 'u2', approver: 'ada' }),
    { code: 'evidence-blocked' });
});

test('批准在办理事务内复核当前封存，撤回与替换竞态不会落账过期判断', t => {
  const { api, gov } = open(t);
  const first = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const replacement = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  gov.bind(bindInput('unit-alpha', first.name));
  gov.replace({ release, unit: 'unit-alpha', case: replacement.name, reason: '采集补件' });
  const view = gov.units(release).units[0];
  assert.equal(view.seal, replacement.seal);
  gov.withdraw({ release, unit: 'unit-alpha', reason: '采集方撤回' });
  assert.throws(
    () => gov.approve({ release, unit: 'unit-alpha', approver: 'ada' }),
    { code: 'evidence-withdrawn' }
  );
  const lineage = gov.lineage({ release, unit: 'unit-alpha' });
  assert.deepEqual(lineage.events.map(row => row.event), ['bound', 'replaced', 'withdrawn']);
  assert.equal(lineage.approvals.length, 0);
});

test('批准回执按内容定址，重复批准幂等，撤回后回执保留但不再有效', t => {
  const { api, gov } = open(t);
  const first = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  gov.bind(bindInput('unit-alpha', first.name));
  const receipt = gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  assert.equal(receipt.created, true);
  assert.equal(receipt.seal, first.seal);
  assert.equal(receipt.trace, first.trace);
  const retry = gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  assert.equal(retry.created, false);
  assert.equal(retry.receipt, receipt.receipt);
  const otherApprover = gov.approve({ release, unit: 'unit-alpha', approver: 'lin' });
  assert.notEqual(otherApprover.receipt, receipt.receipt);
  gov.withdraw({ release, unit: 'unit-alpha', reason: '撤回' });
  const view = gov.units(release).units.find(row => row.unit === 'unit-alpha');
  assert.equal(view.evidenceState, 'withdrawn');
  assert.equal(view.approval.effective, false);
  assert.equal(view.approval.reason, 'evidence-withdrawn');
  const history = gov.lineage({ release, unit: 'unit-alpha' });
  assert.equal(history.approvals.length, 2);
  assert.ok(history.approvals.every(row => row.seal === first.seal));
});

test('一个单元补齐替代证据不影响其他单元的有效批准与发布', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const caseB = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  const caseC = buildSealedCase(api, 'case-c', 'c'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  gov.bind(bindInput('unit-beta', caseB.name));
  gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  gov.approve({ release, unit: 'unit-beta', approver: 'lin' });
  gov.publish({ release, unit: 'unit-alpha' });
  gov.publish({ release, unit: 'unit-beta' });
  gov.replace({ release, unit: 'unit-alpha', case: caseC.name, reason: '补替代证据' });
  const beta = gov.units(release).units.find(row => row.unit === 'unit-beta');
  assert.equal(beta.approval.effective, true);
  assert.equal(beta.published, true);
  const alpha = gov.units(release).units.find(row => row.unit === 'unit-alpha');
  assert.equal(alpha.seal, caseC.seal);
  assert.equal(alpha.approval.effective, false);
  assert.equal(alpha.approval.reason, 'no-approval');
  const rollback = gov.rollback(release);
  assert.deepEqual(rollback.live.map(row => row.unit), ['unit-beta']);
  assert.deepEqual(rollback.rollbacks.map(row => [row.unit, row.reason]),
    [['unit-alpha', 'evidence-replaced']]);
});

test('替代证据需要新批准才能重新上线，重新发布不覆盖线上快照', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const caseB = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  const firstPublish = gov.publish({ release, unit: 'unit-alpha' });
  assert.equal(firstPublish.created, true);
  gov.replace({ release, unit: 'unit-alpha', case: caseB.name });
  assert.throws(() => gov.publish({ release, unit: 'unit-alpha' }),
    { code: 'no-effective-approval' });
  const newApproval = gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  assert.notEqual(newApproval.seal, caseA.seal);
  assert.throws(() => gov.publish({ release, unit: 'unit-alpha' }),
    { code: 'unit-already-published' });
  const report = gov.rollback(release);
  assert.equal(report.rollbacks[0].reason, 'evidence-replaced');
  assert.equal(report.rollbacks[0].effectiveApproval, newApproval.receipt);
  assert.equal(report.rollbacks[0].liveSeal, caseA.seal);
});

test('撤回线上单元必须回滚，持有独立有效证据的单元继续生效', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const caseB = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  gov.bind(bindInput('unit-beta', caseB.name));
  gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  gov.approve({ release, unit: 'unit-beta', approver: 'lin' });
  gov.publish({ release, unit: 'unit-alpha' });
  gov.publish({ release, unit: 'unit-beta' });
  gov.withdraw({ release, unit: 'unit-alpha', reason: '采集撤回' });
  const report = gov.rollback(release);
  assert.equal(report.live.length, 1);
  assert.equal(report.live[0].unit, 'unit-beta');
  assert.equal(report.live[0].liveSeal, caseB.seal);
  assert.equal(report.live[0].effectiveApproval, report.live[0].approvalReceipt);
  assert.equal(report.live[0].effectiveApproval.length, 64);
  assert.deepEqual(report.rollbacks.map(row => [row.unit, row.reason, row.currentCase]),
    [['unit-alpha', 'evidence-withdrawn', caseA.name]]);
  assert.equal(report.rollbacks[0].currentSeal, caseA.seal);
});

test('撤回操作幂等，事件账本保留每一步且序号单调，重办可查已定决定', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  const first = gov.withdraw({ release, unit: 'unit-alpha', reason: 'r1' });
  assert.equal(first.created, true);
  assert.equal(first.seq, 2);
  const again = gov.withdraw({ release, unit: 'unit-alpha', reason: 'r2' });
  assert.equal(again.created, false);
  assert.equal(again.seq, 2);
  const events = gov.lineage({ release, unit: 'unit-alpha' }).events;
  assert.deepEqual(events.map(row => [row.seq, row.event, row.reason]),
    [[1, 'bound', null], [2, 'withdrawn', 'r1']]);
  assert.throws(() => gov.replace({ release, unit: 'unit-alpha', case: caseA.name }),
    { code: 'same-evidence' });
});

test('办理瞬间封存漂移时批准整体失败，不产生任何回执', t => {
  const { store, api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const caseB = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  const browsed = gov.units(release).units[0];
  assert.equal(browsed.seal, caseA.seal);
  // 模拟浏览之后、办理之前，证据指针被并发改到另一份封存（状态表与案件实际封存漂移）
  store.database.prepare(
    'UPDATE gov_unit_evidence SET seal_digest = ? WHERE case_name = ?'
  ).run(caseB.seal, caseA.name);
  assert.throws(
    () => gov.approve({ release, unit: 'unit-alpha', approver: 'ada' }),
    { code: 'evidence-not-current' }
  );
  assert.equal(gov.lineage({ release, unit: 'unit-alpha' }).approvals.length, 0);
  store.database.prepare(
    'UPDATE gov_unit_evidence SET seal_digest = ? WHERE case_name = ?'
  ).run(caseA.seal, caseA.name);
  const fresh = gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  assert.equal(fresh.seal, caseA.seal);
});

test('撤回后的单元可用替代封存重新激活，旧回执不复活', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const caseB = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  const oldReceipt = gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  gov.withdraw({ release, unit: 'unit-alpha' });
  const replaced = gov.replace({ release, unit: 'unit-alpha', case: caseB.name });
  assert.equal(replaced.priorState, 'withdrawn');
  assert.equal(replaced.state, 'active');
  const view = gov.units(release).units[0];
  assert.equal(view.approval.effective, false);
  assert.equal(view.approval.reason, 'no-approval');
  const fresh = gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  assert.notEqual(fresh.receipt, oldReceipt.receipt);
  const lineage = gov.lineage({ release, unit: 'unit-alpha' });
  assert.deepEqual(lineage.events.map(row => row.event), ['bound', 'withdrawn', 'replaced']);
  assert.deepEqual([...new Set(lineage.approvals.map(row => row.seal))].length, 2);
});

test('血缘按批准回执追溯真实采集、封存判定，区分原批准与回滚范围', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  const caseB = buildSealedCase(api, 'case-b', 'b'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  const approval = gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  gov.publish({ release, unit: 'unit-alpha' });
  gov.replace({ release, unit: 'unit-alpha', case: caseB.name, reason: '换采集' });
  const lineage = gov.lineage({ release, unit: 'unit-alpha' });
  assert.equal(lineage.published.seal, caseA.seal);
  assert.equal(lineage.published.approvalReceipt, approval.receipt);
  const original = lineage.approvals.find(row => row.receipt === approval.receipt);
  assert.equal(original.trace, caseA.trace);
  assert.equal(original.verdict, 'eligible');
  const bound = lineage.events.find(row => row.event === 'bound');
  assert.equal(bound.trace, caseA.trace);
  const replacedEvent = lineage.events.find(row => row.event === 'replaced');
  assert.equal(replacedEvent.trace, caseB.trace);
  assert.equal(replacedEvent.priorSeal, caseA.seal);
});

test('发布要求有效批准，未发布单元不出现在回滚视图', t => {
  const { api, gov } = open(t);
  const caseA = buildSealedCase(api, 'case-a', 'a'.repeat(32));
  gov.bind(bindInput('unit-alpha', caseA.name));
  assert.throws(() => gov.publish({ release, unit: 'unit-alpha' }),
    { code: 'no-effective-approval' });
  const empty = gov.rollback(release);
  assert.deepEqual(empty.live, []);
  assert.deepEqual(empty.rollbacks, []);
  gov.approve({ release, unit: 'unit-alpha', approver: 'ada' });
  const published = gov.publish({ release, unit: 'unit-alpha' });
  assert.equal(published.created, true);
  assert.equal(gov.publish({ release, unit: 'unit-alpha' }).created, false);
});

test('未知单元与输入校验返回稳定错误代码', t => {
  const { gov } = open(t);
  assert.throws(() => gov.withdraw({ release, unit: 'ghost' }), { code: 'unit-not-found' });
  assert.throws(() => gov.approve({ release, unit: 'ghost', approver: 'ada' }),
    { code: 'unit-not-found' });
  assert.throws(() => gov.lineage({ release, unit: 'ghost' }), { code: 'unit-not-found' });
  assert.throws(() => gov.approve({ release, unit: 'u', approver: 'bad name!' }),
    { code: 'invalid-input' });
  assert.throws(() => gov.withdraw({ release, unit: 'u', reason: '   ' }),
    { code: 'invalid-input' });
});

const script = fileURLToPath(new URL('../bin/boreal.mjs', import.meta.url));

function runCli(path, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, '--db', path, ...args]);
    let output = '';
    let errors = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { errors += chunk; });
    child.once('error', reject);
    child.once('close', status => resolve({ status, output, errors }));
  });
}

test('两个进程同时把同一封存登记到不同单元，只有所属单元采信', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'boreal-gov-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'ledger.sqlite');
  const setupStore = new GovernanceStore(path);
  try {
    const api = new Casebook(setupStore);
    const sealed = buildSealedCase(api, 'shared-case', 'f'.repeat(32));
    var sharedSeal = sealed.seal;
  } finally {
    setupStore.close();
  }
  const alpha = join(dir, 'alpha.json');
  const beta = join(dir, 'beta.json');
  writeFileSync(alpha, JSON.stringify({ release, unit: 'unit-alpha', case: 'shared-case' }));
  writeFileSync(beta, JSON.stringify({ release, unit: 'unit-beta', case: 'shared-case' }));
  const [left, right] = await Promise.all([
    runCli(path, ['bind-unit', alpha]),
    runCli(path, ['bind-unit', beta])
  ]);
  const winner = [left, right].find(result => result.status === 0);
  const loser = [left, right].find(result => result.status === 1);
  assert.ok(winner, JSON.stringify({ left, right }));
  assert.ok(loser, JSON.stringify({ left, right }));
  assert.match(loser.errors, /evidence-already-attributed/);
  const bound = JSON.parse(winner.output);
  assert.equal(bound.seal, sharedSeal);
  const reader = new GovernanceStore(path);
  try {
    const gov = new GovernanceService(reader);
    const view = gov.units(release);
    assert.equal(view.units.length, 1);
    assert.equal(view.units[0].case, 'shared-case');
  } finally {
    reader.close();
  }
});

test('批准与撤回并发时，撤回生效则无有效批准，账本保持一致', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'boreal-gov-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'ledger.sqlite');
  const setup = new GovernanceStore(path);
  try {
    const api = new Casebook(setup);
    buildSealedCase(api, 'race-case', '9'.repeat(32));
    new GovernanceService(setup).bind(bindInput('unit-race', 'race-case'));
  } finally {
    setup.close();
  }
  const approveFile = join(dir, 'approve.json');
  const withdrawFile = join(dir, 'withdraw.json');
  writeFileSync(approveFile, JSON.stringify({ release, unit: 'unit-race', approver: 'ada' }));
  writeFileSync(withdrawFile, JSON.stringify({ release, unit: 'unit-race', reason: '并发撤回' }));
  const outcomes = [];
  for (let round = 0; round < 5; round += 1) {
    const [approval, withdrawal] = await Promise.all([
      runCli(path, ['approve-unit', approveFile]),
      runCli(path, ['withdraw-unit', withdrawFile])
    ]);
    outcomes.push({ approval, withdrawal });
    const reader = new GovernanceStore(path);
    try {
      const gov = new GovernanceService(reader);
      const view = gov.units(release).units[0];
      const history = gov.lineage({ release, unit: 'unit-race' });
      if (view.evidenceState === 'withdrawn') {
        assert.equal(view.approval.effective, false);
        assert.equal(view.approval.reason, 'evidence-withdrawn');
      }
      for (const row of history.approvals) {
        assert.equal(row.seal, view.seal);
      }
    } finally {
      reader.close();
    }
    if (outcomes.at(-1).withdrawal.status === 0 &&
        JSON.parse(outcomes.at(-1).withdrawal.output).created === false) {
      break;
    }
  }
  const finalReader = new GovernanceStore(path);
  try {
    const gov = new GovernanceService(finalReader);
    const view = gov.units(release).units[0];
    assert.equal(view.evidenceState, 'withdrawn');
    assert.equal(view.approval.effective, false);
  } finally {
    finalReader.close();
  }
});
