/**
 * Sabit eşzamanlılıkla bir listeyi işler.
 * Hedef siteyi boğmamak için her yerde bunu kullan — çıplak Promise.all değil.
 */
export async function mapPool<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;

  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (true) {
      const index = cursor++;
      if (index >= items.length) return;
      results[index] = await fn(items[index]!, index);
    }
  });

  await Promise.all(workers);
  return results;
}

/** Promise'i zaman aşımına uğratır; süre dolarsa fallback döner (throw etmez). */
export async function withTimeout<T>(
  promise: Promise<T>,
  ms: number,
  fallback: T,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Kontrolleri güvenle çalıştırır: biri patlarsa tarama durmaz,
 * sadece o kontrolün bulguları boş döner.
 */
export async function safeRun<T>(
  label: string,
  fn: () => Promise<T[]>,
  onError: (label: string, err: unknown) => void,
): Promise<T[]> {
  try {
    return await fn();
  } catch (err) {
    onError(label, err);
    return [];
  }
}
