import { listPageIds } from './docs-source.mjs';

const START = ['index'];
const COVERAGE = ['not-scanned', 'beyond-the-reference'];
const REFERENCE = ['exit-codes', 'result-line'];

function pagesUnder(folder, ids) {
  return ids.filter((id) => id.startsWith(`${folder}/`));
}

function labelAfterFolder(id) {
  return id.slice(id.lastIndexOf('/') + 1);
}

export function buildSidebar() {
  const ids = listPageIds();
  const settingsScopes = pagesUnder('settings', ids);
  const commands = pagesUnder('commands', ids);

  const placed = new Set([
    ...START,
    ...COVERAGE,
    ...REFERENCE,
    'settings',
    ...settingsScopes,
    ...commands,
  ]);
  const unplaced = ids.filter((id) => !placed.has(id));
  if (unplaced.length > 0) {
    throw new Error(
      `site/navigation.mjs does not place these pages in the sidebar: ${unplaced.join(', ')}. Add each to a group so a reader can reach it.`,
    );
  }
  const missing = [...placed].filter((id) => !ids.includes(id));
  if (missing.length > 0) {
    throw new Error(`site/navigation.mjs places pages that are not in docs/: ${missing.join(', ')}.`);
  }

  return [
    { label: 'Start here', items: START.map((slug) => ({ slug })) },
    {
      label: 'What Debar scans',
      items: COVERAGE.map((slug) => ({ slug })),
    },
    {
      label: 'Reference',
      items: [
        {
          label: 'Settings',
          collapsed: true,
          items: [
            { slug: 'settings', label: 'All settings' },
            ...settingsScopes.map((slug) => ({ slug, label: labelAfterFolder(slug) })),
          ],
        },
        {
          label: 'Commands',
          collapsed: true,
          items: commands.map((slug) => ({ slug, label: labelAfterFolder(slug).replace('-', ' ') })),
        },
        ...REFERENCE.map((slug) => ({ slug })),
      ],
    },
  ];
}
