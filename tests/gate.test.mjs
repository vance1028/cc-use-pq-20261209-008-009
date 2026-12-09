import assert from 'node:assert/strict';
import test from 'node:test';
import { Catalog } from '../lib/catalog/registry.mjs';
import { assess, Policy } from '../lib/release/gate.mjs';
import { Timeline } from '../lib/replay/timeline.mjs';
import { decodePacket, encodePacket } from '../lib/trace/wire.mjs';
import {
  begin, catalog, demoPackets, end, enter, leave, legacy, mapping, migrationEvents, policy, stop, trace
} from '../fixtures/synthetic.mjs';

function evaluate(events, rules = policy) {
  const timeline = new Timeline(new Catalog(catalog));
  timeline.consume(decodePacket(encodePacket(trace, events)));
  return assess(new Policy(rules), timeline.result());
}

test('按不同操作的独立承诺判断有效样本', () => {
  const rules = structuredClone(policy);
  rules.operations.push({
    name: 'verify', minimum: 1, maxFallback: 0, maxErrors: 0, acceptedModes: ['hybrid']
  });
  const verifyPc = '0xdeadbeef01000040';
  const left = evaluate([begin(), mapping(2), enter(3), leave(4), stop(5), end(6)], rules);
  assert.equal(left.verdict, 'blocked');
  assert.equal(left.operations[0].accepted, 1);
  assert.equal(left.operations[1].accepted, 0);
  assert.deepEqual(left.operations[1].reasons, ['insufficient-accepted-samples']);
  const right = evaluate([begin(), mapping(2), enter(3), leave(4), enter(5, { pc: verifyPc }),
    leave(6, { pc: verifyPc }), stop(7), end(8)], rules);
  assert.equal(right.verdict, 'eligible');
  assert.equal(right.operations[1].modes.hybrid, 1);
  assert.deepEqual(right.operations[1].evidence, [
    { start: 5, end: 6, mapping: 2, process: '21/1', thread: 2 }
  ]);
});

test('回退和有效样本两种原因可以同时出现', () => {
  const qualified = evaluate(migrationEvents());
  const failed = evaluate(migrationEvents(legacy));
  assert.equal(qualified.verdict, 'eligible');
  assert.equal(qualified.operations[0].fallback, 1);
  assert.equal(qualified.operations[0].accepted, 1);
  assert.deepEqual(qualified.operations[0].modes, { legacy: 1, hybrid: 0, pqc: 1 });
  assert.equal(failed.verdict, 'blocked');
  assert.equal(failed.operations[0].fallback, 2);
  assert.equal(failed.operations[0].accepted, 0);
  assert.deepEqual(failed.operations[0].reasons, [
    'insufficient-accepted-samples', 'fallback-budget-exceeded'
  ]);
});

test('失败或取消的调用不计为合格或回退，失败单独计入预算', () => {
  const events = [
    begin(), mapping(2), enter(3), leave(4, { outcome: 'cancelled' }),
    enter(5), leave(6, { outcome: 'error' }), enter(7), leave(8), stop(9), end(10)
  ];
  const blocked = evaluate(events);
  const paid = blocked.operations[0];
  assert.equal(paid.accepted, 1);
  assert.equal(paid.cancelled, 1);
  assert.equal(paid.errors, 1);
  assert.equal(paid.fallback, 0);
  assert.equal(paid.evidence.length, 3);
  assert.deepEqual(paid.reasons, ['error-budget-exceeded']);
  const rules = structuredClone(policy);
  rules.operations[0].maxErrors = 1;
  assert.equal(evaluate(events, rules).verdict, 'eligible');
});

test('丢失后的独立成功样本保留，整场结论仍阻塞', () => {
  const timeline = new Timeline(new Catalog(catalog));
  for (const part of demoPackets()[2].parts) {
    timeline.consume(decodePacket(part));
  }
  const report = assess(new Policy(policy), timeline.result());
  assert.equal(report.verdict, 'blocked');
  assert.deepEqual(report.integrity, ['trace-loss', 'unresolved-trace-evidence']);
  assert.equal(report.operations[0].accepted, 1);
  assert.equal(report.operations[0].abandoned, 1);
  assert.equal(report.operations[0].meetsPolicy, true);
});

test('没有终点的成功记录只产生临时结论', () => {
  const report = evaluate([begin(), mapping(2), enter(3), leave(4)]);
  assert.equal(report.verdict, 'provisional');
  assert.equal(report.operations[0].meetsPolicy, true);
  assert.equal(report.operations[0].accepted, 1);
  assert.deepEqual(report.integrity, []);
});

test('策略集有固定摘要、不能为空且每项额度合法', () => {
  const initial = new Policy(policy);
  const edited = structuredClone(policy);
  edited.operations[0].acceptedModes.reverse();
  assert.equal(new Policy(edited).digest, initial.digest);
  edited.operations[0].minimum = 2;
  assert.notEqual(new Policy(edited).digest, initial.digest);
  edited.operations[0].maxErrors = -1;
  assert.throws(() => new Policy(edited), /maxErrors/);
  edited.operations[0].maxErrors = 0;
  edited.operations[0].acceptedModes = ['pqc', 'pqc'];
  assert.throws(() => new Policy(edited), /unique nonempty/);
  edited.operations = [];
  assert.throws(() => new Policy(edited), /needs an operation/);
});
