import { siteOrigin, siteRoot } from './site-address.mjs';

const MAIN = 'main';
const RELEASE_LABEL = /^v\d+\.\d+$/;

const label = process.env.DOCS_VERSION ?? MAIN;
const tree = process.env.DOCS_TREE ?? label;

if (label !== MAIN && !RELEASE_LABEL.test(label)) {
  throw new Error(`DOCS_VERSION must be "main" or a release series such as "v0.5", not "${label}"`);
}
if (tree !== 'latest' && tree !== label) {
  throw new Error(`DOCS_TREE must be "latest" or the version "${label}", not "${tree}"`);
}
if (tree === 'latest' && label === MAIN) {
  throw new Error('"latest" holds a release, never main');
}

export const docsVersion = {
  label,
  tree,
  isUnreleased: label === MAIN,
  isLatestTree: tree === 'latest',
  origin: siteOrigin,
  siteRoot,
  base: `${siteRoot}/${tree}`,
  latestBase: `${siteRoot}/latest`,
  versionsFile: `${siteRoot}/versions.json`,
};
