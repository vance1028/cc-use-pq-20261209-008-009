import { Casebook, caseLimits } from '../casebook/service.mjs';
import { CaseStore } from '../casebook/store.mjs';
import { fields, hexId, identifier, list, requireEvidence } from '../checks.mjs';
import { maxPacketBytes } from '../trace/wire.mjs';

export const bundleFileLimit = 20 * 1024 * 1024;
const maxTextPerPacket = Math.ceil(maxPacketBytes / 3) * 4;
const base64Pattern = /^[A-Za-z0-9+/]+={0,2}$/;

function appendPortablePacket(buffers, input, currentSize) {
  requireEvidence(typeof input === 'string' && input.length > 0 && input.length <= maxTextPerPacket &&
    input.length % 4 === 0 && base64Pattern.test(input),
  'invalid-bundle', '可移交档案的分片必须使用标准 Base64');
  const bytes = Buffer.from(input, 'base64');
  requireEvidence(bytes.toString('base64') === input, 'invalid-bundle',
    '可移交档案的分片编码不是规范形式');
  const size = currentSize + bytes.length;
  requireEvidence(bytes.length <= maxPacketBytes && size <= caseLimits.bytes, 'invalid-bundle',
    '可移交档案中的分片超出证据字节限制');
  buffers.push(bytes);
  return size;
}

function readBundle(input, expectedSeal) {
  hexId(expectedSeal, '预期封存摘要', 64);
  fields(input, ['version', 'seal', 'case', 'configuration', 'catalog', 'packets'], '可移交档案');
  requireEvidence(input.version === 1, 'invalid-bundle', '不支持的可移交档案版本');
  hexId(input.seal, '档案封存摘要', 64);
  requireEvidence(input.seal === expectedSeal, 'wrong-seal', '档案摘要与委托方提供的摘要不一致');
  identifier(input.case, '档案案件名');
  const packets = list(input.packets, '档案分片', caseLimits.packets);
  requireEvidence(packets.length > 0, 'invalid-bundle', '可移交档案没有分片');
  const decoded = [];
  let size = 0;
  for (const value of packets) {
    size = appendPortablePacket(decoded, value, size);
  }
  return decoded;
}

export function verifyPortable(input, expectedSeal) {
  const packets = readBundle(input, expectedSeal);
  const store = new CaseStore(':memory:');
  try {
    const api = new Casebook(store);
    const added = api.registerCatalog(input.catalog);
    const config = input.configuration;
    requireEvidence(config?.catalog === added.digest, 'invalid-bundle',
      '档案目录与案件配置引用的摘要不一致');
    const opened = api.open(input.case, config);
    for (const bytes of packets) {
      requireEvidence(api.admit(input.case, bytes).status === 'admitted', 'invalid-bundle',
        '可移交档案包含重复分片');
    }
    const replayed = api.seal(input.case);
    requireEvidence(replayed.digest === expectedSeal, 'wrong-seal',
      '独立重放得到不同摘要，无法确认档案');
    return {
      case: input.case,
      release: opened.release,
      trace: opened.trace,
      catalog: opened.catalog,
      policy: opened.policy,
      seal: replayed.digest,
      through: replayed.report.through,
      verdict: replayed.report.assessment.verdict,
      packetCount: packets.length,
      verified: true
    };
  } finally {
    store.close();
  }
}
