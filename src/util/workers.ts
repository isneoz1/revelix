// Locates the file of a worker thread, from the sources (.ts) or the built package (dist/*.js).
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export function workerUrl(name: string, importMetaUrl: string, tsRelative: string): URL {
  const built = new URL(`./worker-${name}.js`, importMetaUrl);
  if (importMetaUrl.endsWith('.js') && existsSync(fileURLToPath(built))) return built;
  return new URL(tsRelative, importMetaUrl);
}
