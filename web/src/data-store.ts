// Shared read store for the console (issue #344).
//
// Reads are keyed by request path, including query filters in one normalized
// order, so every view that asks for the same endpoint and filter shares one
// entry. A value younger than the revalidation window is returned without a
// request; older than that, the next read fetches again. Concurrent reads of
// one key share a single in-flight request. Failures are never kept, so a
// retry really retries. A mutation calls clear(): every cached read is dropped
// and a read already in flight cannot put its pre-mutation answer back.

/** A read is served from the store for this long before it is fetched again. */
export const REVALIDATION_WINDOW_MS = 15000;

/** Oldest entries are dropped beyond this bound so filters cannot grow the store without limit. */
const MAX_ENTRIES = 200;

export type ReadOptions = {
  /** Fetch from the network even when a fresh entry exists. */
  fresh?: boolean;
  /** Keep the fetched value for later reads; defaults to true. */
  remember?: boolean;
};

export type DataStore = {
  /** Return a fresh entry, join an in-flight read, or run load() and store it. */
  read<T>(
    path: string,
    load: () => Promise<T>,
    options?: ReadOptions,
  ): Promise<T>;
  /** Drop every entry and detach reads still in flight. */
  clear(): void;
};

type Entry = { storedAt: number; value: unknown };

function sortedQuery(query: string): string {
  const entries = [...new URLSearchParams(query).entries()].sort(
    ([leftName, leftValue], [rightName, rightValue]) => {
      if (leftName !== rightName) return leftName < rightName ? -1 : 1;
      if (leftValue === rightValue) return 0;
      return leftValue < rightValue ? -1 : 1;
    },
  );
  return new URLSearchParams(entries).toString();
}

// Filters live in the query string. Parameter order is normalized so the same
// filter built by two views shares one entry.
function cacheKey(path: string): string {
  const queryAt = path.indexOf("?");
  if (queryAt < 0) return path;
  const query = sortedQuery(path.slice(queryAt + 1));
  const base = path.slice(0, queryAt);
  return query ? `${base}?${query}` : base;
}

export function createDataStore(): DataStore {
  const entries = new Map<string, Entry>();
  const pending = new Map<string, Promise<unknown>>();
  let generation = 0;

  function fetchShared<T>(
    key: string,
    load: () => Promise<T>,
    remember: boolean,
  ): Promise<T> {
    const running = pending.get(key);
    if (running) return running as Promise<T>;
    const startedAt = generation;
    let request: Promise<T>;
    const cleanup = () => {
      if (pending.get(key) === request) pending.delete(key);
    };
    request = (async () => {
      try {
        const value = await load();
        if (startedAt === generation && remember) {
          // Re-insert so eviction drops the least recently stored entry.
          entries.delete(key);
          entries.set(key, { storedAt: Date.now(), value });
          if (entries.size > MAX_ENTRIES) {
            const oldest = entries.keys().next().value;
            if (oldest !== undefined) entries.delete(oldest);
          }
        }
        return value;
      } finally {
        cleanup();
      }
    })();
    pending.set(key, request);
    return request;
  }

  function read<T>(
    path: string,
    load: () => Promise<T>,
    readOptions: ReadOptions = {},
  ): Promise<T> {
    const key = cacheKey(path);
    const remember = readOptions.remember ?? true;
    if (readOptions.fresh) return fetchShared(key, load, remember);
    const entry = entries.get(key);
    if (entry && Date.now() - entry.storedAt < REVALIDATION_WINDOW_MS)
      return Promise.resolve(entry.value as T);
    if (entry) entries.delete(key);
    return fetchShared(key, load, remember);
  }

  function clear(): void {
    generation++;
    entries.clear();
    pending.clear();
  }

  return { read, clear };
}
