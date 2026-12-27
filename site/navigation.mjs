import { listPageIds } from './docs-source.mjs';

const START = ['index'];
const COVERAGE = ['not-scanned', 'beyond-the-reference'];
const REFERENCE = ['exit-codes', 'result-line'];
const SETTINGS = 'settings';
const COMMANDS = 'commands';

function labelOfSegment(segment) {
  const words = segment.replaceAll('-', ' ');
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function labelAfterFolder(id) {
  return id.slice(id.lastIndexOf('/') + 1);
}

function groupOf(folder, ids) {
  const inside = ids.filter((id) => id.startsWith(`${folder}/`));
  const names = [...new Set(inside.map((id) => id.slice(folder.length + 1).split('/')[0]))];
  const items = names.map((name) => {
    const id = `${folder}/${name}`;
    return inside.some((other) => other.startsWith(`${id}/`)) ? groupOf(id, ids) : { slug: id };
  });
  if (ids.includes(folder)) items.unshift({ slug: folder, label: 'Overview' });
  return { label: labelOfSegment(labelAfterFolder(folder)), collapsed: true, items };
}

export function buildSidebar(ids = listPageIds()) {
  const pagesUnder = (folder) => ids.filter((id) => id.startsWith(`${folder}/`));
  const commands = pagesUnder(COMMANDS);
  const elsewhere = [...START, ...COVERAGE, ...REFERENCE, SETTINGS, COMMANDS];
  const guides = [
    ...new Set(ids.map((id) => id.split('/')[0]).filter((top) => !elsewhere.includes(top))),
  ].map((top) => (pagesUnder(top).length > 0 ? groupOf(top, ids) : { slug: top }));

  return [
    { label: 'Start here', items: START.map((slug) => ({ slug })) },
    { label: 'Guides', items: guides },
    { label: 'What Debar scans', items: COVERAGE.map((folder) => groupOf(folder, ids)) },
    {
      label: 'Reference',
      items: [
        {
          label: 'Settings',
          collapsed: true,
          items: [
            { slug: SETTINGS, label: 'All settings' },
            ...pagesUnder(SETTINGS).map((slug) => ({ slug, label: labelAfterFolder(slug) })),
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
