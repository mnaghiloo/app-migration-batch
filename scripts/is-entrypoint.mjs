import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

// Node resolves the module's real path but keeps the invoked directory alias in argv.
export function isEntrypoint(url) {
  if (!process.argv[1]) return false;
  const normalize = file => process.platform === 'win32' ? file.toLowerCase() : file;
  try {
    return normalize(realpathSync.native(process.argv[1])) === normalize(fileURLToPath(url));
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return false;
    throw error;
  }
}
