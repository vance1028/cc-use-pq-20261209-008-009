import { addressLimit, formatAddress } from '../checks.mjs';

function atOrAfter(regions, base) {
  let low = 0;
  let high = regions.length;
  while (low < high) {
    const center = Math.floor((low + high) / 2);
    if (regions[center].base < base) {
      low = center + 1;
    } else {
      high = center;
    }
  }
  return low;
}

function lifetime(event) {
  return `${event.pid}/${event.generation}`;
}

export class AddressSpace {
  #active = new Map();
  #lastGeneration = new Map();

  start(event) {
    if (this.#active.has(event.pid)) {
      return 'process-already-active';
    }
    if ((this.#lastGeneration.get(event.pid) ?? 0) >= event.generation) {
      return 'generation-reused';
    }
    const key = lifetime(event);
    this.#lastGeneration.set(event.pid, event.generation);
    this.#active.set(event.pid, { key, generation: event.generation, regions: [] });
    return null;
  }

  get(event) {
    const current = this.#active.get(event.pid);
    return current?.generation === event.generation ? current : null;
  }

  stop(event) {
    if (!this.get(event)) {
      return 'unknown-process';
    }
    this.#active.delete(event.pid);
    return null;
  }

  invalidate() {
    this.#active.clear();
  }

  activeKeys() {
    return [...this.#active.values()].map(process => process.key);
  }

  map(event, catalog) {
    const current = this.get(event);
    if (!current) {
      return 'unknown-process';
    }
    const base = BigInt(event.base);
    const size = BigInt(event.size);
    const offset = BigInt(event.offset);
    const imageSize = catalog.sizeOf(event.image);
    if (size === 0n || base + size > addressLimit || offset + size > (imageSize ?? addressLimit)) {
      return 'mapping-outside-image';
    }
    const { regions } = current;
    const index = atOrAfter(regions, base);
    const previous = regions[index - 1];
    const next = regions[index];
    if ((previous && previous.end > base) || (next && base + size > next.base)) {
      return 'mapping-overlap';
    }
    regions.splice(index, 0, {
      base,
      end: base + size,
      offset,
      image: event.image,
      mapSeq: event.seq
    });
    return null;
  }

  unmap(event) {
    const current = this.get(event);
    if (!current) {
      return { error: 'unknown-process' };
    }
    const base = BigInt(event.base);
    const index = atOrAfter(current.regions, base);
    if (current.regions[index]?.base !== base) {
      return { error: 'mapping-not-found' };
    }
    const [region] = current.regions.splice(index, 1);
    return { mapSeq: region.mapSeq, process: current.key };
  }

  resolve(event, catalog) {
    const current = this.get(event);
    if (!current) {
      return { kind: 'unknown-process', process: lifetime(event), pc: event.pc, mapSeq: null };
    }
    const pc = BigInt(event.pc);
    const index = atOrAfter(current.regions, pc);
    const region = current.regions[index]?.base === pc
      ? current.regions[index] : current.regions[index - 1];
    if (!region || pc >= region.end) {
      return { kind: 'unmapped-pc', process: current.key, pc: event.pc, mapSeq: null };
    }
    const offset = pc - region.base + region.offset;
    return {
      ...catalog.lookup(region.image, offset),
      process: current.key,
      pc: formatAddress(pc),
      mapSeq: region.mapSeq
    };
  }
}
