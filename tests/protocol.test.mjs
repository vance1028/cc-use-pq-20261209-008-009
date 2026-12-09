import assert from 'node:assert/strict';
import test from 'node:test';
import { decodePacket, encodePacket, maxPacketBytes, maxSequence } from '../lib/trace/wire.mjs';
import { Catalog } from '../lib/catalog/registry.mjs';
import { evidenceAt } from '../lib/trace/evidence.mjs';
import {
  begin, catalog, demoPackets, end, enter, mapping, modern, recalculateChecksum, trace
} from '../fixtures/synthetic.mjs';

test('BRL1 解码恢复 64 位程序地址与构建 ID', () => {
  const events = [begin(), mapping(2), enter(3, { pc: '0xffffffffffffffff' }), end(4)];
  const bytes = encodePacket(trace, events);
  assert.equal(bytes.toString('ascii', 0, 4), 'BRL1');
  assert.equal(bytes.readUInt16LE(6), 40);
  assert.equal(bytes.readUInt32LE(24), 1);
  assert.equal(bytes.readUInt32LE(28), 4);
  assert.equal(bytes.readUInt32LE(32), 4);
  const decoded = decodePacket(bytes);
  assert.deepEqual(decoded.events, events);
  assert.equal(decoded.checksum, bytes.subarray(-32).toString('hex'));
  assert.equal(decoded.terminal, true);
});

test('从视图读一个分片不会读取相邻数据', () => {
  const packet = encodePacket(trace, [end(1)]);
  const view = Buffer.concat([Buffer.from('prefix'), packet, Buffer.from('suffix')])
    .subarray(6, 6 + packet.length);
  assert.equal(decodePacket(view).trace, trace);
  assert.deepEqual(decodePacket(view).events, [end(1)]);
  assert.throws(() => decodePacket(Buffer.concat([view, view])), { code: 'invalid-packet' });
});

test('格式、记录边界和校验错误各有明确故障', () => {
  const source = encodePacket(trace, [begin(), end(2)]);
  const corrupted = Buffer.from(source);
  corrupted[48] ^= 1;
  assert.throws(() => decodePacket(corrupted), /checksum/);
  assert.throws(() => decodePacket(source.subarray(0, 39)), /size/);
  assert.throws(() => decodePacket(source.subarray(0, -1)), /length/);
  assert.throws(() => decodePacket(Buffer.alloc(maxPacketBytes + 1)), /size/);
  const edits = [
    [4, 2, /format/],
    [5, 1, /flags/],
    [44, 99, /record or flags/],
    [46, 7, /record length/],
    [56, 3, /contiguous/],
    [28, 3, /declared range/]
  ];
  for (const [offset, value, reason] of edits) {
    const bytes = Buffer.from(source);
    bytes[offset] = value;
    assert.throws(() => decodePacket(recalculateChecksum(bytes)), reason);
  }
});

test('显式丢失的序号范围可以到达 uint32 上限', () => {
  const events = [{ seq: 1, type: 'loss', through: maxSequence }];
  const packet = decodePacket(encodePacket(trace, events));
  assert.equal(packet.last, maxSequence);
  assert.equal(packet.events.length, 1);
  assert.equal(packet.terminal, false);
  assert.throws(() => encodePacket(trace, [end(1), end(2)]), /last record/);
  assert.throws(() => encodePacket(trace, [{ seq: 2, type: 'loss', through: 1 }]), /reversed/);
  assert.throws(() => encodePacket(trace, [begin(1, { generation: 0 })]), /positive/);
  assert.throws(() => encodePacket(trace, [enter(1, { thread: 0 })]), /positive/);
  assert.throws(() => encodePacket(trace, [enter(1, { pc: '0x10000000000000000' })]), /address/);
});

test('目录摘要与输入中映像、符号排列和地址前导零无关', () => {
  const reordered = structuredClone(catalog);
  reordered.images.reverse();
  for (const image of reordered.images) {
    image.size = '0x0100';
    image.symbols.reverse();
  }
  const standard = new Catalog(catalog);
  const normalized = new Catalog(reordered);
  assert.equal(standard.digest, normalized.digest);
  assert.deepEqual(standard.snapshot(), normalized.snapshot());
  const copy = standard.snapshot();
  copy.images[0].symbols[0].operation = 'nonsense';
  assert.deepEqual(standard.snapshot(), normalized.snapshot());
});

test('符号解析区分未知构建、段间空洞和终点', () => {
  const builds = new Catalog(catalog);
  assert.equal(builds.lookup(modern, 0xfn).kind, 'unknown-symbol');
  assert.equal(builds.lookup(modern, 0x10n).symbol, 'migrationSign');
  assert.equal(builds.lookup(modern, 0x2fn).symbol, 'migrationSign');
  assert.equal(builds.lookup(modern, 0x30n).kind, 'unknown-symbol');
  assert.equal(builds.lookup(modern, 0x40n).mode, 'hybrid');
  assert.equal(builds.lookup(modern, 0x70n).operation, null);
  assert.equal(builds.lookup('d'.repeat(32), 0x10n).kind, 'unknown-build');
  assert.equal(builds.sizeOf('d'.repeat(32)), null);
});

test('目录拒绝会导致歧义的输入', () => {
  const overlap = structuredClone(catalog);
  overlap.images[0].symbols[1].begin = '0x2f';
  assert.throws(() => new Catalog(overlap), /overlapping symbol/);
  const duplicate = structuredClone(catalog);
  duplicate.images.push(duplicate.images[0]);
  assert.throws(() => new Catalog(duplicate), /repeats/);
  const inconsistent = structuredClone(catalog);
  inconsistent.images[1].symbols[2].mode = 'legacy';
  assert.throws(() => new Catalog(inconsistent), /operation for a mode/);
  const outside = structuredClone(catalog);
  outside.images[0].size = '0x40';
  assert.throws(() => new Catalog(outside), /outside/);
});

test('证据定位区分后来分片、隐式缺档和证据布局不一致', () => {
  const bytes = demoPackets()[0].parts[1];
  const packet = decodePacket(bytes);
  const report = {
    case: 'migration', trace, terminal: false, through: 0,
    packets: [{ ...packet, records: packet.events.length, size: bytes.length, state: 'pending' }]
  };
  assert.equal(evidenceAt(report, null, 5, () => bytes).state, 'missing');
  assert.equal(evidenceAt(report, null, 7, () => bytes).record.type, 'enter');
  assert.equal(evidenceAt(report, null, 11, () => bytes).state, 'not-received');
  assert.deepEqual(evidenceAt(report, null, 7, () => bytes).calls, []);
  assert.throws(() => evidenceAt(report, null, 7, () => demoPackets()[1].parts[1]),
    { code: 'archive-mismatch' });
});
