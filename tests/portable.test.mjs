import assert from 'node:assert/strict';
import test from 'node:test';
import { Casebook } from '../lib/casebook/service.mjs';
import { CaseStore } from '../lib/casebook/store.mjs';
import { verifyPortable } from '../lib/archive/portable.mjs';
import { encodePacket } from '../lib/trace/wire.mjs';
import { catalog, demoPackets, end, trace } from '../fixtures/synthetic.mjs';

function exported(t, index = 0) {
  const store = new CaseStore(':memory:');
  t.after(() => store.close());
  const api = new Casebook(store);
  api.registerCatalog(catalog);
  const scenario = demoPackets()[index];
  api.open(scenario.name, scenario.config);
  for (const bytes of scenario.parts) {
    api.admit(scenario.name, bytes);
  }
  assert.throws(() => api.bundle(scenario.name), { code: 'case-open' });
  const checkpoint = api.seal(scenario.name);
  return { checkpoint, bundle: api.bundle(scenario.name) };
}

test('把封存案件迁移到独立重放环境后仍可核验，乱序不影响摘要', t => {
  const { bundle, checkpoint } = exported(t);
  assert.equal(bundle.seal, checkpoint.digest);
  bundle.packets.reverse();
  const result = verifyPortable(bundle, checkpoint.digest);
  assert.equal(result.seal, checkpoint.digest);
  assert.equal(result.packetCount, 2);
  assert.equal(result.through, 10);
  assert.equal(result.verdict, 'eligible');
  assert.equal(result.verified, true);
});

test('已知摘要独立于档案内部字段，替换目录与修改策略均可识别', t => {
  const { bundle, checkpoint } = exported(t);
  const otherSeal = 'a'.repeat(64);
  assert.throws(() => verifyPortable(bundle, otherSeal), { code: 'wrong-seal' });
  const changed = structuredClone(bundle);
  changed.catalog.images[0].name = 'changed';
  assert.throws(() => verifyPortable(changed, checkpoint.digest), { code: 'invalid-bundle' });
  changed.catalog = bundle.catalog;
  changed.configuration.policy.operations[0].maxFallback = 2;
  assert.throws(() => verifyPortable(changed, checkpoint.digest), { code: 'wrong-seal' });
});

test('导出可含被阻塞证据，重复、缺失及伪造分片无法通过重放', t => {
  const { bundle, checkpoint } = exported(t, 2);
  assert.equal(verifyPortable(bundle, checkpoint.digest).verdict, 'blocked');
  const changed = structuredClone(bundle);
  changed.packets.push(changed.packets[0]);
  assert.throws(() => verifyPortable(changed, checkpoint.digest), { code: 'invalid-bundle' });
  changed.packets = [bundle.packets[0]];
  assert.throws(() => verifyPortable(changed, checkpoint.digest), { code: 'incomplete-case' });
  changed.packets = [encodePacket(trace, [end(1)]).toString('base64')];
  assert.throws(() => verifyPortable(changed, checkpoint.digest), { code: 'wrong-trace' });
  changed.packets[0] = 'AA*1';
  assert.throws(() => verifyPortable(changed, checkpoint.digest), { code: 'invalid-bundle' });
});
