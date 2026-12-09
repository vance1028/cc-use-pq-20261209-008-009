import {
  address, compareKey, fields, formatAddress, hexId, identifier, list, requireEvidence,
  sealObject, unique
} from '../checks.mjs';

export const modes = Object.freeze(['legacy', 'hybrid', 'pqc']);
export const maxImages = 1024;
export const maxSymbols = 8192;

function parseSymbol(input, location, imageSize) {
  fields(input, ['name', 'begin', 'end', 'operation', 'mode'], location);
  const name = identifier(input.name, `${location}.name`);
  const begin = address(input.begin, `${location}.begin`);
  const end = address(input.end, `${location}.end`);
  requireEvidence(end > begin && end <= imageSize, 'invalid-input',
    `${location} has a range outside its image`);
  if (input.operation === null) {
    requireEvidence(input.mode === null, 'invalid-input', `${location} needs an operation for a mode`);
  } else {
    identifier(input.operation, `${location}.operation`);
    requireEvidence(modes.includes(input.mode), 'invalid-input', `${location} uses an unknown mode`);
  }
  return { name, begin, end, operation: input.operation, mode: input.mode };
}

function parseImage(input) {
  fields(input, ['id', 'name', 'size', 'symbols'], 'image');
  const id = hexId(input.id, 'image.id');
  const name = identifier(input.name, 'image.name');
  const size = address(input.size, 'image.size');
  requireEvidence(size > 0n, 'invalid-input', 'Image size must be positive');
  const symbols = list(input.symbols, 'image.symbols', maxSymbols)
    .map((value, index) => parseSymbol(value, `symbol ${index} of ${name}`, size))
    .sort((a, b) => compareKey(a.begin, b.begin));
  for (let index = 1; index < symbols.length; index += 1) {
    requireEvidence(symbols[index - 1].end <= symbols[index].begin, 'invalid-input',
      `Image ${name} contains overlapping symbol ranges`);
  }
  return { id, name, size, symbols };
}

function canonicalImage(image) {
  return {
    ...image,
    size: formatAddress(image.size),
    symbols: image.symbols.map(symbol => ({
      ...symbol, begin: formatAddress(symbol.begin), end: formatAddress(symbol.end)
    }))
  };
}

function findSymbol(symbols, offset) {
  let low = 0;
  let high = symbols.length;
  while (low < high) {
    const mid = Math.floor((low + high) / 2);
    if (symbols[mid].begin <= offset) {
      low = mid + 1;
    } else {
      high = mid;
    }
  }
  const candidate = symbols[low - 1];
  return candidate && offset < candidate.end ? candidate : null;
}

export class Catalog {
  #images = new Map();
  #snapshot;
  #digest;

  constructor(input) {
    fields(input, ['version', 'images'], 'catalog');
    requireEvidence(input.version === 1, 'invalid-input', 'Unsupported catalog version');
    const images = list(input.images, 'catalog.images', maxImages).map(parseImage);
    images.sort((a, b) => compareKey(a.id, b.id));
    for (const image of images) {
      unique(this.#images, image.id, 'catalog.images');
      this.#images.set(image.id, image);
    }
    this.#snapshot = { version: 1, images: images.map(canonicalImage) };
    this.#digest = sealObject(this.#snapshot);
  }

  get digest() {
    return this.#digest;
  }

  snapshot() {
    return structuredClone(this.#snapshot);
  }

  sizeOf(id) {
    return this.#images.get(id)?.size ?? null;
  }

  lookup(id, offset) {
    const image = this.#images.get(id);
    if (!image) {
      return { kind: 'unknown-build', image: id, offset: formatAddress(offset) };
    }
    const symbol = findSymbol(image.symbols, offset);
    if (!symbol) {
      return { kind: 'unknown-symbol', image: id, offset: formatAddress(offset) };
    }
    return {
      kind: 'symbol',
      image: id,
      imageName: image.name,
      offset: formatAddress(offset),
      symbol: symbol.name,
      symbolBegin: formatAddress(symbol.begin),
      operation: symbol.operation,
      mode: symbol.mode
    };
  }
}
