import { readFileSync } from 'node:fs';
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import { docsVersion } from './version.mjs';
import { buildSidebar } from './navigation.mjs';

const REPOSITORY = 'https://github.com/debar-security/debar';
const DESCRIPTION =
  'Debar scans files for malware with existing signature databases, in a much smaller footprint and far faster. These pages tell you what to configure and how to use it.';

const redirectsFromThisTree = JSON.parse(readFileSync(new URL('./redirects.json', import.meta.url), 'utf8'));
const redirects = Object.fromEntries(
  Object.entries(redirectsFromThisTree).map(([moved, now]) => [moved, `${docsVersion.base}${now}`]),
);

export default defineConfig({
  site: docsVersion.origin,
  base: docsVersion.base,
  trailingSlash: 'always',
  build: { format: 'directory' },
  redirects,
  integrations: [
    starlight({
      title: 'Debar',
      description: DESCRIPTION,
      favicon: '/favicon.svg',
      social: [{ icon: 'github', label: 'Debar on GitHub', href: REPOSITORY }],
      sidebar: buildSidebar(),
      customCss: ['./src/styles/site.css'],
      components: { SiteTitle: './src/components/SiteTitle.astro' },
      routeMiddleware: './src/route-middleware.mjs',
      pagination: false,
    }),
  ],
});
