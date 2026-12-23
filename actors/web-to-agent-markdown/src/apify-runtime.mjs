import { mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';

/**
 * Dual-mode Apify Runtime Bridge.
 * - Uses official `apify` SDK v4 (Actor.init / Actor.pushData / Actor.charge / Actor.setValue / Actor.exit)
 *   whenever running on Apify Cloud or when the `apify` package is installed without `--standalone`.
 * - Seamlessly falls back to a zero-bloat local Apify Storage-compatible runtime writing standard
 *   `storage/datasets/default/000000001.json` and `storage/key_value_stores/default/OUTPUT.json` files.
 */
export async function createActorRuntime({
  standalone = false,
  storageDir = process.env.APIFY_LOCAL_STORAGE_DIR || path.resolve(process.cwd(), 'storage'),
  inputFile = null,
  cliInput = null,
  eventPricesUsd = {},
  purgeLocalStorage = false,
} = {}) {
  const isAtHome = process.env.APIFY_IS_AT_HOME === '1' || process.env.APIFY_IS_AT_HOME === 'true';
  let apifyActor = null;

  if (!standalone && (isAtHome || !cliInput)) {
    try {
      const mod = await import('apify');
      if (mod?.Actor) {
        apifyActor = mod.Actor;
      }
    } catch {
      // Zero-bloat standalone fallback when `apify` is not installed locally.
    }
  }

  const charges = new Map();

  if (apifyActor && (isAtHome || (!cliInput && !inputFile))) {
    await apifyActor.init();
    return {
      mode: isAtHome ? 'apify-cloud' : 'apify-sdk-local',
      storageDir,
      async getInput() {
        return (await apifyActor.getInput()) ?? {};
      },
      async charge(eventName, count = 1) {
        charges.set(eventName, (charges.get(eventName) || 0) + count);
        if (typeof apifyActor.charge === 'function') {
          try {
            const res = await apifyActor.charge({ eventName, count });
            return { eventChargeLimitReached: Boolean(res?.eventChargeLimitReached) };
          } catch (err) {
            console.warn(`[apify-runtime] Actor.charge(${eventName}) warning: ${err?.message || err}`);
            return { eventChargeLimitReached: false, chargeError: String(err?.message || err) };
          }
        }
        return { eventChargeLimitReached: false };
      },
      async pushData(item, eventName = null) {
        if (eventName) {
          charges.set(eventName, (charges.get(eventName) || 0) + 1);
          const res = await apifyActor.pushData(item, eventName);
          return { eventChargeLimitReached: Boolean(res?.eventChargeLimitReached) };
        }
        await apifyActor.pushData(item);
        return { eventChargeLimitReached: false };
      },
      async setValue(key, value) {
        await apifyActor.setValue(key, value);
      },
      getChargeSummary() {
        return buildChargeSummary(charges, eventPricesUsd);
      },
      async exit() {
        await apifyActor.exit();
      },
    };
  }

  // Local Apify-compatible storage fallback
  const datasetDir = path.join(storageDir, 'datasets', 'default');
  const kvDir = path.join(storageDir, 'key_value_stores', 'default');
  if (purgeLocalStorage) {
    await rm(datasetDir, { recursive: true, force: true });
  }
  await mkdir(datasetDir, { recursive: true });
  await mkdir(kvDir, { recursive: true });

  let itemCounter = 0;

  return {
    mode: 'standalone-local',
    storageDir,
    datasetDir,
    kvDir,
    async getInput() {
      if (cliInput) return cliInput;
      const candidatePath = inputFile || path.join(kvDir, 'INPUT.json');
      try {
        const raw = await readFile(candidatePath, 'utf8');
        return JSON.parse(raw);
      } catch {
        return {};
      }
    },
    async charge(eventName, count = 1) {
      charges.set(eventName, (charges.get(eventName) || 0) + count);
      return { eventChargeLimitReached: false };
    },
    async pushData(item, eventName = null) {
      if (eventName) {
        charges.set(eventName, (charges.get(eventName) || 0) + 1);
      }
      itemCounter += 1;
      const fileName = `${String(itemCounter).padStart(9, '0')}.json`;
      const targetPath = path.join(datasetDir, fileName);
      await writeFile(targetPath, `${JSON.stringify(item, null, 2)}\n`, 'utf8');
      return { eventChargeLimitReached: false, filePath: targetPath };
    },
    async setValue(key, value) {
      const ext = typeof value === 'string' ? '.txt' : '.json';
      const targetPath = path.join(kvDir, `${key}${ext}`);
      const payload = typeof value === 'string' ? value : `${JSON.stringify(value, null, 2)}\n`;
      await writeFile(targetPath, payload, 'utf8');
      return targetPath;
    },
    getChargeSummary() {
      return buildChargeSummary(charges, eventPricesUsd);
    },
    async exit() {
      // No-op in standalone mode so programmatic callers & tests continue cleanly.
    },
  };
}

function buildChargeSummary(charges, eventPricesUsd) {
  const events = {};
  let estimatedTotalUsd = 0;
  for (const [name, count] of charges.entries()) {
    const unitPriceUsd = Number(eventPricesUsd[name] ?? 0);
    const subtotalUsd = Number((count * unitPriceUsd).toFixed(6));
    events[name] = { count, unitPriceUsd, subtotalUsd };
    estimatedTotalUsd += subtotalUsd;
  }
  return {
    events,
    estimatedTotalUsd: Number(estimatedTotalUsd.toFixed(6)),
  };
}
