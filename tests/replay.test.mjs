import assert from 'node:assert/strict';
import test from 'node:test';
import { Catalog } from '../lib/catalog/registry.mjs';
import { Timeline, orderedPrefix } from '../lib/replay/timeline.mjs';
import { decodePacket, encodePacket } from '../lib/trace/wire.mjs';
import {
  base, begin, catalog, demoPackets, end, enter, leave, legacy, mapping, migrationEvents,
  modern, pc, stop, trace, unmapping
} from '../fixtures/synthetic.mjs';

function replay(events) {
  const timeline = new Timeline(new Catalog(catalog));
  timeline.consume(decodePacket(encodePacket(trace, events)));
  return timeline.result();
}

test('乱序到达只暴露连续前缀，填齐后按照地址生命周期回放', () => {
  const [first, second] = demoPackets()[0].parts.map(decodePacket);
  const waiting = orderedPrefix([second]);
  assert.equal(waiting.through, 0);
  assert.equal(waiting.terminal, false);
  assert.deepEqual(waiting.missing, { first: 1, last: 5 });
  const ready = orderedPrefix([second, first]);
  const timeline = new Timeline(new Catalog(catalog));
  assert.throws(() => timeline.consume(second), { code: 'replay-order' });
  for (const packet of ready.ready) {
    timeline.consume(packet);
  }
  const report = timeline.result();
  assert.equal(report.through, 10);
  assert.equal(report.terminal, true);
  assert.deepEqual(report.issues, []);
  assert.deepEqual(report.calls.map(call => [call.entryPc, call.mapSeq, call.image]),
    [[pc, 2, legacy], [pc, 6, modern]]);
  assert.throws(() => timeline.consume(first), { code: 'replay-order' });
});

test('允许相邻映射，同进程拒绝交叠，其他进程地址互不影响', () => {
  const boundary = '0xdeadbeef01000080';
  const result = replay([
    begin(), begin(2, { pid: 22 }),
    mapping(3, legacy, { size: '0x80' }),
    mapping(4, modern, { base: boundary, size: '0x80' }),
    mapping(5, modern, { base: '0xdeadbeef0100007f', size: '0x2' }),
    mapping(6, modern, { pid: 22 }),
    enter(7, { pid: 22 }), enter(8), leave(9, { pid: 22 }), leave(10), stop(11), stop(12, { pid: 22 }),
    end(13)
  ]);
  assert.deepEqual(result.issues.map(issue => issue.code), ['mapping-overlap']);
  assert.deepEqual(result.calls.map(call => [call.process, call.image, call.mapSeq]),
    [['22/1', modern, 6], ['21/1', legacy, 3]]);
  assert.deepEqual(result.liveProcesses, []);
});

test('映像偏移限制和 64 位地址边界分别校验', () => {
  const top = '0xffffffffffffff80';
  const result = replay([
    begin(),
    mapping(2, modern, { base: top, size: '0x81' }),
    mapping(3, modern, { size: '0x81', offset: '0x80' }),
    mapping(4, modern, { base: top, size: '0x80' }),
    enter(5, { pc: '0xffffffffffffff90' }), leave(6, { pc: '0xffffffffffffff91' }),
    stop(7), end(8)
  ]);
  assert.deepEqual(result.issues.map(x => x.code), ['mapping-outside-image', 'mapping-outside-image']);
  assert.deepEqual(result.calls.map(row => [row.mode, row.mapSeq, row.exitPc]),
    [['pqc', 4, '0xffffffffffffff91']]);
});

test('卸载后用同一地址复载不能完成旧调用', () => {
  const result = replay([
    begin(), mapping(2, legacy), enter(3), unmapping(4), mapping(5), leave(6),
    enter(7), leave(8, { pc: '0xdeadbeef01000012' }), stop(9), end(10)
  ]);
  assert.deepEqual(result.issues.map(issue => issue.code), [
    'unloaded-with-open-calls', 'unmatched-return'
  ]);
  assert.deepEqual(result.calls.map(row => [row.start, row.end, row.status, row.mode]), [
    [3, 4, 'abandoned', 'legacy'], [7, 8, 'completed', 'pqc']
  ]);
});

test('同一线程的返回错配会关闭未完成栈，独立线程保持正确', () => {
  const otherPc = '0xdeadbeef01000042';
  const result = replay([
    begin(), mapping(2), enter(3), enter(4, { pc: otherPc }), enter(5, { thread: 3 }),
    leave(6), leave(7, { thread: 3 }), leave(8), stop(9), end(10)
  ]);
  assert.deepEqual(result.issues.map(issue => issue.code), ['unmatched-return', 'orphan-return']);
  assert.deepEqual(result.calls.map(call => [call.start, call.status, call.thread]), [
    [4, 'abandoned', 2], [3, 'abandoned', 2], [5, 'completed', 3]
  ]);
  assert.equal(result.pendingCalls, 0);
});

test('没有事件的中段与采集器确认丢失产生不同的可见结果', () => {
  const packets = demoPackets()[2].parts.map(decodePacket);
  const timeline = new Timeline(new Catalog(catalog));
  timeline.consume(packets[0]);
  const interrupted = timeline.result();
  assert.deepEqual(interrupted.losses.map(item => [item.first, item.last]), [[4, 6]]);
  assert.equal(interrupted.through, 6);
  assert.equal(interrupted.terminal, false);
  assert.equal(interrupted.calls[0].outcome, 'records-lost');
  timeline.consume(packets[1]);
  const recovered = timeline.result();
  assert.equal(recovered.through, 13);
  assert.deepEqual(recovered.calls.map(call => [call.process, call.status]),
    [['21/1', 'abandoned'], ['21/2', 'completed']]);
  assert.equal(recovered.issues[0].code, 'unknown-process');
  assert.equal(recovered.issues[0].seq, 7);
});

test('停止与重启后过去映射不能为新代际提供归属', () => {
  const result = replay([
    begin(), mapping(2), enter(3), stop(4), begin(5), begin(6, { generation: 2 }),
    enter(7, { generation: 2 }), leave(8, { generation: 2 }),
    enter(9), stop(10, { generation: 2 }), end(11)
  ]);
  assert.deepEqual(result.issues.map(x => x.code), ['stopped-with-open-calls', 'generation-reused',
    'unmapped-pc', 'unmapped-pc', 'unknown-process']);
  assert.deepEqual(result.calls.map(row => [row.process, row.attribution, row.outcome]),
    [['21/1', 'symbol', 'process-stopped'], ['21/2', 'unmapped-pc', 'ok']]);
});

test('非零文件偏移和未知构建保留可查询的证据', () => {
  const result = replay([
    begin(), mapping(2, modern, { size: '0x10', offset: '0x40' }),
    enter(3, { pc: base }), leave(4, { pc: base }), unmapping(5),
    mapping(6, 'd'.repeat(32)), enter(7), leave(8), stop(9), end(10)
  ]);
  assert.equal(result.calls[0].operation, 'verify');
  assert.deepEqual(result.issues.map(x => [x.code, x.image]), [
    ['unknown-build', 'd'.repeat(32)], ['unknown-build', 'd'.repeat(32)]
  ]);
  const snapshot = replay(migrationEvents());
  snapshot.calls[0].start = 100;
  assert.equal(replay(migrationEvents()).calls[0].start, 3);
});
