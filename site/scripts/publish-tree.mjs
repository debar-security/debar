import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { siteOrigin, siteRoot } from '../site-address.mjs';
import { compareReleases, compareSeries, seriesOfTag } from './series.mjs';

const MAIN = 'main';

export function readVersions(pagesDirectory) {
  const file = join(pagesDirectory, 'versions.json');
  if (!existsSync(file)) return { latest: null, versions: [], releases: {} };
  return JSON.parse(readFileSync(file, 'utf8'));
}

function orderedVersions(labels) {
  const releases = labels.filter((label) => label !== MAIN).sort((a, b) => compareSeries(b, a));
  return labels.includes(MAIN) ? [...releases, MAIN] : releases;
}

function replaceTree(pagesDirectory, tree, builtDirectory) {
  const destination = join(pagesDirectory, tree);
  rmSync(destination, { recursive: true, force: true });
  mkdirSync(destination, { recursive: true });
  cpSync(builtDirectory, destination, { recursive: true });
}

export function publishTree({ pagesDirectory, release, versionedBuild, latestBuild }) {
  const { latest, versions, releases } = readVersions(pagesDirectory);
  const version = release === MAIN ? MAIN : seriesOfTag(release);
  const isOlderThan = (held) => release !== MAIN && held !== undefined && compareReleases(release, held) < 0;

  let newLatest = latest;
  if (release !== MAIN && !isOlderThan(releases[latest])) {
    if (!latestBuild) throw new Error(`${release} is the newest release, so it needs a build for /latest/`);
    replaceTree(pagesDirectory, 'latest', latestBuild);
    newLatest = version;
  }
  const newReleases = { ...releases };
  if (!isOlderThan(releases[version])) {
    replaceTree(pagesDirectory, version, versionedBuild);
    if (release !== MAIN) newReleases[version] = release;
  }

  const allVersions = orderedVersions([...new Set([...versions, version])]);
  const published = { latest: newLatest, versions: allVersions, releases: newReleases };
  writeFileSync(join(pagesDirectory, 'versions.json'), `${JSON.stringify(published, null, 2)}\n`);
  writeSiteRoot(pagesDirectory, newLatest);
  return published;
}

function writeSiteRoot(pagesDirectory, latest) {
  const entry = `${siteRoot}/${latest ? 'latest' : MAIN}/`;
  const entryUrl = `${siteOrigin}${entry}`;
  writeFileSync(join(pagesDirectory, '.nojekyll'), '');
  writeFileSync(
    join(pagesDirectory, 'index.html'),
    `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Debar documentation</title>
<meta name="description" content="Debar documentation: every setting, command and result, for each release.">
<link rel="canonical" href="${entryUrl}">
<meta http-equiv="refresh" content="0; url=${entry}">
<p><a href="${entry}">Debar documentation</a></p>
</html>
`,
  );

  const sitemapLines = ['User-agent: *', 'Allow: /'];
  const latestSitemap = join(pagesDirectory, 'latest', 'sitemap-0.xml');
  const rootSitemap = join(pagesDirectory, 'sitemap.xml');
  if (latest && existsSync(latestSitemap)) {
    cpSync(latestSitemap, rootSitemap);
    sitemapLines.push(`Sitemap: ${siteOrigin}${siteRoot}/sitemap.xml`);
  } else {
    rmSync(rootSitemap, { force: true });
  }
  writeFileSync(join(pagesDirectory, 'robots.txt'), `${sitemapLines.join('\n')}\n`);

  const notFound = [latest ? 'latest' : MAIN, '404.html'];
  const notFoundFile = join(pagesDirectory, ...notFound);
  if (existsSync(notFoundFile)) cpSync(notFoundFile, join(pagesDirectory, '404.html'));
}

function option(name) {
  const at = process.argv.indexOf(`--${name}`);
  return at === -1 ? undefined : process.argv[at + 1];
}

if (process.argv[1] === new URL(import.meta.url).pathname) {
  const pagesDirectory = option('pages');
  const release = option('release');
  const versionedBuild = option('versioned-build');
  if (!pagesDirectory || !release || !versionedBuild) {
    console.error('usage: publish-tree.mjs --pages DIR --release main|vX.Y.Z --versioned-build DIR [--latest-build DIR]');
    process.exit(2);
  }
  const result = publishTree({ pagesDirectory, release, versionedBuild, latestBuild: option('latest-build') });
  console.log(JSON.stringify(result));
}
