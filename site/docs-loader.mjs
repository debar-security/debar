import { join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { glob } from 'astro/loaders';
import { docsDirectory, hasFrontMatter, listPageFiles, pageFromMarkdown, pageIdOf, readPage } from './docs-source.mjs';
import { docsVersion } from './version.mjs';

export function docsPages() {
  return {
    name: 'debar-docs',
    load: async (context) => {
      const files = listPageFiles();
      const written = files.filter((file) => hasFrontMatter(readPage(file)));
      await glob({
        pattern: written,
        base: docsDirectory,
        generateId: ({ entry }) => pageIdOf(entry),
      }).load(context);
      const root = fileURLToPath(context.config.root);
      for (const file of files.filter((file) => !written.includes(file))) {
        const id = pageIdOf(file);
        const path = join(docsDirectory, file);
        const markdown = readPage(file);
        const { title, description, body } = pageFromMarkdown(markdown, file, docsVersion.base);
        context.store.set({
          id,
          data: await context.parseData({ id, data: { title, description }, filePath: path }),
          body,
          filePath: relative(root, path),
          digest: context.generateDigest(markdown),
          rendered: await context.renderMarkdown(body, { fileURL: pathToFileURL(path) }),
        });
      }
    },
  };
}
