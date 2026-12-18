// How the page notices that one of an instance's workers stopped without a word, as
// when the browser kills it: each worker holds a Web Lock for as long as it runs, and
// announces it on the instance's crash channel. The browser releases a worker's locks
// when the worker stops, which grants the page's waiting request for the lock. A
// worker blocked in Rayon still holds its lock.
import type { CrashReport } from "./protocol";

/** Holds a lock until this worker stops, and announces it on `crashChannel`. */
export async function holdLivenessLock(crashChannel: string): Promise<void> {
  // Web Locks need a secure context, as does the OPFS storage WalletKit opens.
  if (!("locks" in navigator)) return;
  const lock = `${crashChannel}:${crypto.randomUUID()}`;
  await new Promise<void>((held, failed) => {
    navigator.locks
      .request(lock, () => {
        held();
        return new Promise<never>(() => {});
      })
      .catch(failed);
  });
  const channel = new BroadcastChannel(crashChannel);
  channel.postMessage({ held: lock } satisfies CrashReport);
  channel.close();
}
