import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { docsSchema, i18nSchema } from '@astrojs/starlight/schema';
import { docsDirectory, pageIdOf } from '../docs-source.mjs';

export const collections = {
  docs: defineCollection({
    loader: glob({
      pattern: '**/*.md',
      base: docsDirectory,
      generateId: ({ entry }) => pageIdOf(entry),
    }),
    schema: docsSchema(),
  }),
  i18n: defineCollection({ loader: { name: 'no-translations', load: async () => {} }, schema: i18nSchema() }),
};
