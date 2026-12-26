/** The person's own work, kept in this browser on this device, so that closing the tab loses nothing. It goes nowhere else. */

const NAME = "argus";
const KEY = "work";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const asked = indexedDB.open(NAME, 1);
    asked.onupgradeneeded = () => asked.result.createObjectStore(KEY);
    asked.onsuccess = () => resolve(asked.result);
    asked.onerror = () => reject(asked.error);
  });
}

async function run<T>(mode: IDBTransactionMode, act: (store: IDBObjectStore) => IDBRequest<T>): Promise<T | undefined> {
  try {
    const db = await open();
    return await new Promise((resolve, reject) => {
      const transaction = db.transaction(KEY, mode);
      const asked = act(transaction.objectStore(KEY));
      transaction.oncomplete = () => {
        db.close();
        resolve(asked.result);
      };
      transaction.onerror = transaction.onabort = () => {
        db.close();
        reject(transaction.error);
      };
    });
  } catch {
    return undefined; // a private window keeps nothing: the page works all the same
  }
}

let mine: Promise<boolean> | undefined;

/** Only one tab keeps work, so that two tabs never write over each other. The first one has it until it closes. */
export function holdWork(): Promise<boolean> {
  const ask = () =>
    new Promise<boolean>((resolve) => {
      navigator.locks
        .request("argus-work", { ifAvailable: true }, (lock) => {
          resolve(lock !== null);
          return lock === null ? undefined : new Promise<void>(() => {});
        })
        .catch(() => resolve(true));
    });
  if (!("locks" in navigator)) return Promise.resolve(true);
  // A tab that is loaded again may ask a moment before its former self has let go.
  mine ??= ask().then((got) => got || new Promise((later) => setTimeout(later, 400)).then(ask));
  return mine;
}

export const readWork = <T>(): Promise<T | undefined> => run<T>("readonly", (store) => store.get(KEY) as IDBRequest<T>);
export const keepWork = async (work: unknown): Promise<boolean> => (await run("readwrite", (store) => store.put(work, KEY))) !== undefined;
export const forgetWork = (): Promise<unknown> => run("readwrite", (store) => store.delete(KEY));

export function save(name: string, text: string, type: string): void {
  const address = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = address;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(address), 10_000);
}
