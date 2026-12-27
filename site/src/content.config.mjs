import { defineCollection } from 'astro:content';
import { docsSchema, i18nSchema } from '@astrojs/starlight/schema';
import { docsPages } from '../docs-loader.mjs';

export const collections = {
  docs: defineCollection({
    loader: docsPages(),
    schema: docsSchema(),
  }),
  i18n: defineCollection({ loader: { name: 'no-translations', load: async () => {} }, schema: i18nSchema() }),
};
