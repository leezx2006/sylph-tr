// Compatibility adapter for pinned vinext 0.0.50 on Windows. Keep the upstream
// HTTP server and application; normalize only its startup static-cache keys.
import {readFileSync} from 'node:fs';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

export function normalizeStaticCache(cache) {
  if (!(cache.entries instanceof Map)) throw new Error('Unsupported vinext static-cache layout');
  const entries = new Map();
  for (const [name, entry] of cache.entries) {
    const key = name.replaceAll('\\', '/');
    if (key === '/.vite' || key.startsWith('/.vite/')) continue;
    if (entries.has(key)) throw new Error('Ambiguous normalized static-cache path');
    entries.set(key, entry);
  }
  cache.entries = entries;
  return cache;
}

export async function startConsole({web, port, host = '127.0.0.1'}) {
  if (!Number.isInteger(port) || port < 0 || port > 65535 || host !== '127.0.0.1') {
    throw new Error('Expected a loopback console port');
  }
  const production = path.join(web, 'node_modules/vinext/dist/server/prod-server.js');
  const metadata = JSON.parse(readFileSync(path.resolve(path.dirname(production), '../../package.json'), 'utf8'));
  if (metadata.version !== '0.0.50') throw new Error('Review static-cache compatibility before changing vinext version');
  const {StaticFileCache} = await import(pathToFileURL(path.join(path.dirname(production), 'static-file-cache.js')).href);
  const original = StaticFileCache.create;
  StaticFileCache.create = async function (...args) { return normalizeStaticCache(await original.apply(this, args)); };
  const {startProdServer} = await import(pathToFileURL(production).href);
  return startProdServer({port, host, outDir: path.join(web, 'dist')});
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  if (args.length !== 4 || args[0] !== '--hostname' || args[2] !== '--port') {
    throw new Error('Usage: start_node_console.mjs --hostname 127.0.0.1 --port PORT');
  }
  await startConsole({web: process.cwd(), host: args[1], port: Number(args[3])});
}
