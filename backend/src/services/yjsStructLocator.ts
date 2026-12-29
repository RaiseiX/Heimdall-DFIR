import * as Y from 'yjs';
import * as decoding from 'lib0/decoding';

export type StructId = { client: number; clock: number };
export type StructLocator = (id: StructId) => any | null;

const endOf = (struct: any): number => struct.id.clock + struct.length;

function findStruct(structs: any[], clock: number): any | null {
  let low = 0;
  let high = structs.length - 1;
  while (low <= high) {
    const middle = (low + high) >> 1;
    const struct = structs[middle];
    if (clock < struct.id.clock) high = middle - 1;
    else if (clock >= endOf(struct)) low = middle + 1;
    else return struct;
  }
  return null;
}

function dependencies(struct: any): StructId[] {
  if (!(struct instanceof Y.Item)) return [];
  return [struct.origin, struct.rightOrigin, struct.parent].filter((id): id is Y.ID => id instanceof Y.ID);
}

// Follows the integration order of Yjs: a struct is applied once its client has no gap and every id it refers to is known.
function canApplyFully(doc: Y.Doc, byClient: Map<number, any[]>): boolean {
  const known = new Map<number, number>();
  const knownClock = (client: number): number => known.get(client) ?? Y.getState(doc.store, client);
  const position = new Map<number, number>();
  const waiting = new Map<number, Set<number>>();
  const queue = Array.from(byClient.keys());
  let remaining = 0;
  for (const list of byClient.values()) remaining += list.length;

  while (queue.length > 0) {
    const client = queue.pop() as number;
    const list = byClient.get(client) as any[];
    const start = position.get(client) ?? 0;
    let next = start;
    for (; next < list.length; next += 1) {
      const struct = list[next];
      if (struct.id.clock > knownClock(client)) return false;
      const missing = dependencies(struct).find((id) => id.clock >= knownClock(id.client));
      if (missing) {
        if (missing.client === client || !byClient.has(missing.client)) return false;
        const waiters = waiting.get(missing.client) ?? new Set<number>();
        waiting.set(missing.client, waiters.add(client));
        break;
      }
      known.set(client, Math.max(knownClock(client), endOf(struct)));
    }
    position.set(client, next);
    remaining -= next - start;
    if (next > start) {
      queue.push(...(waiting.get(client) ?? []));
      waiting.delete(client);
    }
  }
  return remaining === 0;
}

const pendingLength = (doc: Y.Doc): number =>
  (doc.store.pendingStructs ? (Y.decodeUpdateV2(doc.store.pendingStructs.update).structs as any[]) : [])
    .reduce((total, struct) => total + (struct instanceof Y.Skip ? 0 : struct.length), 0);

// Pending structs were stored without a full check, so an update must not bring them into the document.
function releasesPending(doc: Y.Doc, update: Uint8Array): boolean {
  if (doc.store.pendingStructs === null) return false;
  const clone = new Y.Doc({ gc: false });
  try {
    Y.applyUpdate(clone, Y.encodeStateAsUpdate(doc));
    const before = pendingLength(clone);
    Y.applyUpdate(clone, update);
    return pendingLength(clone) !== before;
  } catch {
    return true;
  } finally {
    clone.destroy();
  }
}

/**
 * Resolves ids the way Yjs does when it applies the update: a struct already in the document always wins.
 * Returns null when the update overlaps itself or cannot be applied fully, because Yjs could then apply something else than what was checked.
 */
export function createStructLocator(doc: Y.Doc, structs: any[], update: Uint8Array): StructLocator | null {
  // Yjs only applies the last section of a client but decodes them all.
  const sections = decoding.readVarUint(decoding.createDecoder(update));
  if (sections !== new Set(structs.map((struct) => struct.id.client)).size) return null;

  const byClient = new Map<number, any[]>();
  for (const struct of structs) {
    // An empty struct makes the whole document impossible to encode.
    if (!(struct.length > 0)) return null;
    if (!(struct instanceof Y.Item) && !(struct instanceof Y.GC)) continue;
    const list = byClient.get(struct.id.client);
    if (list) list.push(struct);
    else byClient.set(struct.id.client, [struct]);
  }
  for (const list of byClient.values()) {
    list.sort((a, b) => a.id.clock - b.id.clock);
    for (let i = 1; i < list.length; i += 1) if (list[i].id.clock < endOf(list[i - 1])) return null;
  }
  if (!canApplyFully(doc, byClient) || releasesPending(doc, update)) return null;

  return (id) => {
    if (Y.getState(doc.store, id.client) > id.clock) return Y.getItem(doc.store, id as any);
    const list = byClient.get(id.client);
    return list ? findStruct(list, id.clock) : null;
  };
}

/** When Yjs applies only the end of a struct, a reload gives that end the position of the stored part. */
export function storedStart(doc: Y.Doc, struct: any): any | null {
  const state = Y.getState(doc.store, struct.id.client);
  if (!(struct instanceof Y.Item) || state <= struct.id.clock || state >= endOf(struct)) return null;
  return Y.getItem(doc.store, Y.createID(struct.id.client, state - 1));
}

type DeleteRanges = Map<number, { clock: number; len: number }[]>;

/** Yjs never writes empty or overlapping ranges: the first make it throw, the second multiply its work. */
export function hasMalformedDeletes(deletes: DeleteRanges): boolean {
  for (const ranges of deletes.values()) {
    if (ranges.some((range) => !(range.len > 0))) return true;
    const sorted = [...ranges].sort((a, b) => a.clock - b.clock);
    for (let i = 1; i < sorted.length; i += 1) if (sorted[i].clock < sorted[i - 1].clock + sorted[i - 1].len) return true;
  }
  return false;
}

/** Yjs keeps such deletions and applies them to content that another user writes later. */
export function deletesUnknownContent(doc: Y.Doc, structs: any[], deletes: DeleteRanges): boolean {
  const ends = new Map<number, number>();
  for (const struct of structs) if (!(struct instanceof Y.Skip)) ends.set(struct.id.client, Math.max(ends.get(struct.id.client) ?? 0, endOf(struct)));
  for (const [client, ranges] of deletes) {
    const end = Math.max(Y.getState(doc.store, client), ends.get(client) ?? 0);
    if (ranges.some((range) => range.clock + range.len > end)) return true;
  }
  return false;
}
