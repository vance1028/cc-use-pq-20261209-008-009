import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { CaseStore } from '../lib/casebook/store.mjs';
import { Casebook } from '../lib/casebook/service.mjs';
import { decodePacket, encodePacket } from '../lib/trace/wire.mjs';
import {
  begin, catalog, configuration, demoPackets, end, enter, mapping, migrationEvents,
  modern, recalculateChecksum, trace
} from '../fixtures/synthetic.mjs';

function workspace(t) {
  const dir = mkdtempSync(join(tmpdir(), 'boreal-test-'));
  const stores = [];
  t.after(() => {
    for (const store of stores) {
      store.close();
    }
    rmSync(dir, { recursive: true, force: true });
  });
  return { dir, path: join(dir, 'records.sqlite'), stores };
}

function open(t, fixture) {
  const store = new CaseStore(fixture?.path ?? ':memory:');
  if (fixture) {
    fixture.stores.push(store);
  } else {
    t.after(() => store.close());
  }
  const api = new Casebook(store);
  return { store, api };
}

function setup(api) {
  const first = api.registerCatalog(catalog);
  assert.equal(first.created, true);
  const { config } = demoPackets()[0];
  assert.equal(first.digest, config.catalog);
  const opened = api.open('migration', config);
  assert.equal(opened.created, true);
  return opened;
}

test('输入确认幂等，范围冲突不覆盖之前入账的分片', t => {
  const { api } = open(t);
  setup(api);
  const [earlier, later] = demoPackets()[0].parts;
  const original = api.admit('migration', earlier);
  assert.equal(original.through, 5);
  const repeated = api.admit('migration', earlier);
  assert.equal(repeated.status, 'duplicate');
  assert.equal(repeated.packet, original.packet);
  const different = encodePacket(trace, [mapping(2, modern)]);
  assert.throws(() => api.admit('migration', different), { code: 'packet-overlap' });
  assert.equal(api.inspect('migration').report.through, 5);
  assert.equal(api.admit('migration', later).complete, true);
  const terminal = api.inspect('migration');
  assert.equal(terminal.digest, null);
  assert.equal(terminal.report.assessment.verdict, 'provisional');
  const archive = api.seal('migration');
  assert.equal(archive.report.assessment.verdict, 'eligible');
  assert.throws(() => api.admit('migration', different), { code: 'case-sealed' });
  assert.equal(api.admit('migration', earlier).status, 'duplicate');
  assert.deepEqual(api.seal('migration'), { ...archive, created: false });
});

test('应用重开后保留待回放分片及封存摘要', t => {
  const fixture = workspace(t);
  const { path } = fixture;
  const [first, second] = demoPackets()[0].parts;
  const firstConnection = new CaseStore(path);
  try {
    const api = new Casebook(firstConnection);
    setup(api);
    const pending = api.admit('migration', second);
    assert.deepEqual(pending.missing, { first: 1, last: 5 });
    assert.throws(() => api.seal('migration'), { code: 'incomplete-case' });
    assert.throws(() => api.verify('migration'), { code: 'case-open' });
    assert.equal(api.at('migration', 2).state, 'missing');
    assert.equal(api.at('migration', 7).state, 'pending');
  } finally {
    firstConnection.close();
  }
  const secondConnection = new CaseStore(path);
  let digest;
  try {
    const api = new Casebook(secondConnection);
    assert.equal(api.inspect('migration').report.packets[0].state, 'pending');
    assert.equal(api.admit('migration', first).through, 10);
    digest = api.seal('migration').digest;
  } finally {
    secondConnection.close();
  }
  const { api } = open(t, fixture);
  assert.deepEqual(api.verify('migration'), {
    case: 'migration', digest, verdict: 'eligible', verified: true
  });
  const item = api.at('migration', 3);
  assert.equal(item.seal, digest);
  assert.equal(item.record.type, 'enter');
  assert.equal(item.calls[0].mapPacket, decodePacket(first).checksum);
  assert.equal(item.calls[0].endPacket, decodePacket(first).checksum);
  assert.equal(api.at('migration', 11).state, 'after-terminal');
});

test('同一份输入的封存摘要与抵达顺序无关', t => {
  const left = open(t).api;
  const right = open(t).api;
  setup(left);
  setup(right);
  const [first, second] = demoPackets()[0].parts;
  left.admit('migration', first);
  left.admit('migration', second);
  right.admit('migration', second);
  right.admit('migration', first);
  assert.deepEqual(left.seal('migration'), right.seal('migration'));
});

test('配置的目录策略和追踪归属绑定在首个案件声明上', t => {
  const { api } = open(t);
  const original = setup(api);
  assert.equal(api.registerCatalog(catalog).created, false);
  assert.deepEqual(api.open('migration', configuration()), { ...original, created: false });
  assert.throws(() => api.open('other', configuration()), { code: 'trace-in-use' });
  const changed = configuration();
  changed.policy = structuredClone(changed.policy);
  changed.policy.operations[0].maxFallback = 0;
  assert.throws(() => api.open('migration', changed), { code: 'case-conflict' });
  const another = configuration('d'.repeat(32));
  another.catalog = 'e'.repeat(64);
  assert.throws(() => api.open('another', another), { code: 'catalog-not-found' });
  assert.throws(() => api.admit('migration', demoPackets()[1].parts[0]), { code: 'wrong-trace' });
  assert.equal(api.inspect('migration').report.through, 0);
});

test('尾标记不能越过已接收分片，越过已知结尾的输入不入账', t => {
  const { api } = open(t);
  setup(api);
  api.admit('migration', encodePacket(trace, [enter(5)]));
  assert.throws(() => api.admit('migration', encodePacket(trace, [end(3)])), { code: 'early-end' });
  assert.equal(api.inspect('migration').report.packets.length, 1);
  const tail = api.admit('migration', encodePacket(trace, [end(8)]));
  assert.equal(tail.pendingPackets, 2);
  assert.throws(() => api.admit('migration', encodePacket(trace, [end(10)])), { code: 'after-end' });
  assert.deepEqual(api.inspect('migration').report.packets.map(packet => packet.first), [5, 8]);
});

test('重新播放能发现有合法尾摘要但与原始收据不符的档案', t => {
  const fixture = workspace(t);
  const { path } = fixture;
  const { api } = open(t, fixture);
  setup(api);
  const bytes = encodePacket(trace, migrationEvents());
  api.admit('migration', bytes);
  const sealed = api.seal('migration');
  const replacement = Buffer.from(bytes);
  replacement[56 + 8 + 4] = 2;
  recalculateChecksum(replacement);
  assert.notEqual(decodePacket(replacement).checksum, decodePacket(bytes).checksum);
  const raw = new DatabaseSync(path);
  try {
    raw.prepare('UPDATE packets SET bytes = ? WHERE name = ?').run(replacement, 'migration');
    assert.equal(api.inspect('migration').digest, sealed.digest);
    assert.throws(() => api.verify('migration'), { code: 'archive-mismatch' });
    assert.throws(() => api.at('migration', 2), { code: 'archive-mismatch' });
  } finally {
    raw.close();
  }
});

test('SQLite 回滚保留初始档案，拒绝接管其他应用的数据库', t => {
  const fixture = workspace(t);
  const { path } = fixture;
  const raw = new DatabaseSync(path);
  try {
    raw.exec('CREATE TABLE foreign_data (value TEXT); INSERT INTO foreign_data VALUES (\'original\')');
    assert.throws(() => new CaseStore(path), { code: 'foreign-database' });
    assert.equal(raw.prepare('SELECT value FROM foreign_data').get().value, 'original');
  } finally {
    raw.close();
  }
  const { store, api } = open(t);
  const source = JSON.stringify(catalog);
  assert.throws(() => store.transaction(() => {
    store.saveCatalog('transient', source);
    throw new Error('interrupted');
  }), /interrupted/);
  assert.equal(store.catalog('transient'), undefined);
  assert.equal(api.registerCatalog(catalog).created, true);
});

const script = fileURLToPath(new URL('../bin/boreal.mjs', import.meta.url));

function admitInProcess(path, packetFile) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [script, '--db', path, 'admit', 'migration', packetFile]);
    let output = '';
    let errors = '';
    child.stdout.setEncoding('utf8').on('data', chunk => { output += chunk; });
    child.stderr.setEncoding('utf8').on('data', chunk => { errors += chunk; });
    child.once('error', reject);
    child.once('close', status => resolve({ status, output, errors }));
  });
}

test('两个独立进程的重叠导入只接受一个完整分片', async t => {
  const fixture = workspace(t);
  const { dir, path } = fixture;
  const { api } = open(t, fixture);
  setup(api);
  const first = join(dir, 'a.brl');
  const second = join(dir, 'b.brl');
  writeFileSync(first, encodePacket(trace, [begin(), mapping(2)]));
  writeFileSync(second, encodePacket(trace, [begin(), mapping(2, 'a'.repeat(32))]));
  const results = await Promise.all([admitInProcess(path, first), admitInProcess(path, second)]);
  const winner = results.find(result => result.status === 0);
  const loser = results.find(result => result.status === 1);
  assert.ok(winner, JSON.stringify(results));
  assert.ok(loser, JSON.stringify(results));
  assert.equal(JSON.parse(winner.output).status, 'admitted');
  assert.match(loser.errors, /packet-overlap/);
  const report = api.inspect('migration').report;
  assert.equal(report.packets.length, 1);
  assert.equal(report.packets[0].checksum, JSON.parse(winner.output).packet);
  assert.equal(report.through, 2);
});
