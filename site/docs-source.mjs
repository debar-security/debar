import { readdirSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const docsDirectory = join(dirname(fileURLToPath(import.meta.url)), '..', 'docs');

const GENERATED_REFERENCE_FOLDER = 'reference/';

export function pageIdOf(pathUnderDocs) {
  const withoutExtension = pathUnderDocs.split(sep).join('/').replace(/\.md$/, '');
  const withoutFolder = withoutExtension.startsWith(GENERATED_REFERENCE_FOLDER)
    ? withoutExtension.slice(GENERATED_REFERENCE_FOLDER.length)
    : withoutExtension;
  return withoutFolder.endsWith('/index') ? withoutFolder.slice(0, -'/index'.length) : withoutFolder;
}

export function listPageIds() {
  const ids = [];
  const walk = (folder) => {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const path = join(folder, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.name.endsWith('.md')) ids.push(pageIdOf(relative(docsDirectory, path)));
    }
  };
  walk(docsDirectory);
  return ids.sort();
}
