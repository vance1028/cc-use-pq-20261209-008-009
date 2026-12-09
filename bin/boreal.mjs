import { openSync, closeSync, fstatSync, readSync } from 'node:fs';
import { bundleFileLimit, verifyPortable } from '../lib/archive/portable.mjs';
import { Casebook } from '../lib/casebook/service.mjs';
import { CaseStore } from '../lib/casebook/store.mjs';
import { EvidenceError, requireEvidence } from '../lib/checks.mjs';
import { GovernanceService } from '../lib/governance/service.mjs';
import { GovernanceStore } from '../lib/governance/store.mjs';
import { maxPacketBytes } from '../lib/trace/wire.mjs';

const jsonLimit = 4 * 1024 * 1024;

function boundedFile(path, limit) {
  const fd = openSync(path, 'r');
  try {
    const stat = fstatSync(fd);
    requireEvidence(stat.isFile() && stat.size <= limit, 'invalid-file',
      `文件必须是大小不超过 ${limit} 字节的普通文件`);
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const count = readSync(fd, bytes, offset, bytes.length - offset, null);
      if (count === 0) {
        break;
      }
      offset += count;
    }
    requireEvidence(offset === stat.size, 'invalid-file', '读取期间文件长度发生变化');
    return bytes.subarray(0, offset);
  } finally {
    closeSync(fd);
  }
}

function json(path, limit = jsonLimit) {
  const bytes = boundedFile(path, limit);
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new EvidenceError('invalid-json', '配置必须是有效的 UTF-8 JSON');
  }
}

const commands = new Map([
  ['catalog', { syntax: 'catalog <目录文件>', run: (api, file) => api.registerCatalog(json(file)) }],
  ['open', { syntax: 'open <案件> <配置文件>', run: (api, name, file) => api.open(name, json(file)) }],
  ['admit', { syntax: 'admit <案件> <追踪分片>', run: (api, name, file) =>
    api.admit(name, boundedFile(file, maxPacketBytes)) }],
  ['inspect', { syntax: 'inspect <案件>', run: (api, name) => api.inspect(name) }],
  ['at', { syntax: 'at <案件> <序号>', run: (api, name, seq) => {
    requireEvidence(/^[1-9][0-9]{0,9}$/.test(seq), 'usage', '序号必须是正十进制整数');
    return api.at(name, Number(seq));
  } }],
  ['seal', { syntax: 'seal <案件>', run: (api, name) => api.seal(name) }],
  ['verify', { syntax: 'verify <案件>', run: (api, name) => api.verify(name) }],
  ['bundle', { syntax: 'bundle <案件>', run: (api, name) => api.bundle(name) }],
  ['compare', { syntax: 'compare <基准案件> <候选案件>', run: (api, left, right) => api.compare(left, right) }],
  ['release', { syntax: 'release <版本>', run: (api, release) => api.release(release) }],
  ['bind-unit', { governance: true, syntax: 'bind-unit <绑定文件>',
    run: (api, file) => api.bind(json(file)) }],
  ['withdraw-unit', { governance: true, syntax: 'withdraw-unit <撤回文件>',
    run: (api, file) => api.withdraw(json(file)) }],
  ['replace-unit', { governance: true, syntax: 'replace-unit <替换文件>',
    run: (api, file) => api.replace(json(file)) }],
  ['approve-unit', { governance: true, syntax: 'approve-unit <批准文件>',
    run: (api, file) => api.approve(json(file)) }],
  ['publish-unit', { governance: true, syntax: 'publish-unit <发布文件>',
    run: (api, file) => api.publish(json(file)) }],
  ['units', { governance: true, syntax: 'units <版本>',
    run: (api, release) => api.units(release) }],
  ['rollback', { governance: true, syntax: 'rollback <版本>',
    run: (api, release) => api.rollback(release) }],
  ['lineage', { governance: true, syntax: 'lineage <血缘文件>',
    run: (api, file) => api.lineage(json(file)) }]
]);

function usage() {
  return ['用法', '  node bin/boreal.mjs check-bundle <档案文件> <封存摘要>', ...[...commands.values()].map(command =>
    `  node bin/boreal.mjs --db <数据库> ${command.syntax}`)].join('\n');
}

function run(args) {
  if (args.length === 1 && args[0] === '--help') {
    console.log(usage());
    return;
  }
  if (args[0] === 'check-bundle') {
    requireEvidence(args.length === 3, 'usage', usage());
    console.log(JSON.stringify(verifyPortable(json(args[1], bundleFileLimit), args[2]), null, 2));
    return;
  }
  const [flag, path, name, ...argumentsList] = args;
  const command = commands.get(name);
  requireEvidence(flag === '--db' && path && command && command.run.length === argumentsList.length + 1,
    'usage', usage());
  const store = command.governance ? new GovernanceStore(path) : new CaseStore(path);
  try {
    const api = command.governance ? new GovernanceService(store) : new Casebook(store);
    console.log(JSON.stringify(command.run(api, ...argumentsList), null, 2));
  } finally {
    store.close();
  }
}

try {
  run(process.argv.slice(2));
} catch (error) {
  let code = 'operation-failed';
  if (error instanceof EvidenceError) {
    code = error.code;
  } else if (error.errcode === 5 || error.errcode === 6) {
    code = 'ledger-busy';
  } else if (error.code === 'ENOENT') {
    code = 'file-not-found';
  }
  console.error(JSON.stringify({ error: code, message: error.message }));
  process.exitCode = code === 'usage' ? 2 : 1;
}
