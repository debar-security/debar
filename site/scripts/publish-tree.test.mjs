import assert from 'node:assert/strict';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { publishTree } from './publish-tree.mjs';
import { compareSeries, seriesOfTag } from './series.mjs';

function builtTree(marker) {
  const root = mkdtempSync(join(tmpdir(), 'built-'));
  writeFileSync(join(root, 'index.html'), marker);
  writeFileSync(join(root, '404.html'), `404 ${marker}`);
  writeFileSync(join(root, 'sitemap-0.xml'), `<sitemap>${marker}</sitemap>`);
  return root;
}

const pagesDirectory = () => mkdtempSync(join(tmpdir(), 'pages-'));
const read = (...parts) => readFileSync(join(...parts), 'utf8');

test('a release tag names its minor series', () => {
  assert.equal(seriesOfTag('v0.5.2'), 'v0.5');
  assert.equal(seriesOfTag('v12.0.0'), 'v12.0');
  assert.throws(() => seriesOfTag('v0.5.0-rc.1'));
  assert.throws(() => seriesOfTag('main'));
});

test('series compare as numbers, not text', () => {
  assert.ok(compareSeries('v0.10', 'v0.9') > 0);
  assert.ok(compareSeries('v1.0', 'v0.99') > 0);
  assert.equal(compareSeries('v0.5', 'v0.5'), 0);
});

test('main alone is published at /main/ and the root points there', () => {
  const pages = pagesDirectory();
  const result = publishTree({ pagesDirectory: pages, release: 'main', versionedBuild: builtTree('m1') });
  assert.deepEqual(result, { latest: null, versions: ['main'], releases: {} });
  assert.equal(read(pages, 'main', 'index.html'), 'm1');
  assert.ok(!existsSync(join(pages, 'latest')));
  assert.match(read(pages, 'index.html'), /url=\/debar\/main\//);
  assert.ok(!existsSync(join(pages, 'sitemap.xml')));
  assert.doesNotMatch(read(pages, 'robots.txt'), /Sitemap/);
  assert.ok(existsSync(join(pages, '.nojekyll')));
});

test('the first release becomes /latest/ and the root points there', () => {
  const pages = pagesDirectory();
  publishTree({ pagesDirectory: pages, release: 'main', versionedBuild: builtTree('m1') });
  const result = publishTree({
    pagesDirectory: pages,
    release: 'v0.1.0',
    versionedBuild: builtTree('r1'),
    latestBuild: builtTree('r1-latest'),
  });
  assert.deepEqual(result, { latest: 'v0.1', versions: ['v0.1', 'main'], releases: { 'v0.1': 'v0.1.0' } });
  assert.equal(read(pages, 'latest', 'index.html'), 'r1-latest');
  assert.equal(read(pages, 'v0.1', 'index.html'), 'r1');
  assert.match(read(pages, 'index.html'), /url=\/debar\/latest\//);
  assert.equal(read(pages, 'sitemap.xml'), '<sitemap>r1-latest</sitemap>');
  assert.match(read(pages, 'robots.txt'), /Sitemap: https:\/\/debar-security\.github\.io\/debar\/sitemap\.xml/);
  assert.equal(read(pages, '404.html'), '404 r1-latest');
});

test('a newer release moves /latest/ and leaves the older tree as it was', () => {
  const pages = pagesDirectory();
  publishTree({ pagesDirectory: pages, release: 'v0.9.0', versionedBuild: builtTree('r9'), latestBuild: builtTree('r9-latest') });
  publishTree({ pagesDirectory: pages, release: 'v0.10.0', versionedBuild: builtTree('r10'), latestBuild: builtTree('r10-latest') });
  assert.equal(read(pages, 'v0.9', 'index.html'), 'r9');
  assert.equal(read(pages, 'v0.10', 'index.html'), 'r10');
  assert.equal(read(pages, 'latest', 'index.html'), 'r10-latest');
  assert.deepEqual(JSON.parse(read(pages, 'versions.json')), {
    latest: 'v0.10',
    versions: ['v0.10', 'v0.9'],
    releases: { 'v0.9': 'v0.9.0', 'v0.10': 'v0.10.0' },
  });
});

test('a patch release of an older series replaces only that series', () => {
  const pages = pagesDirectory();
  publishTree({ pagesDirectory: pages, release: 'v0.2.0', versionedBuild: builtTree('r2'), latestBuild: builtTree('r2-latest') });
  publishTree({ pagesDirectory: pages, release: 'v0.1.0', versionedBuild: builtTree('r1'), latestBuild: builtTree('r1-latest') });
  assert.equal(read(pages, 'latest', 'index.html'), 'r2-latest');
  assert.equal(read(pages, 'v0.1', 'index.html'), 'r1');
  assert.equal(JSON.parse(read(pages, 'versions.json')).latest, 'v0.2');
});

const publishRelease = (pages, release) =>
  publishTree({
    pagesDirectory: pages,
    release,
    versionedBuild: builtTree(release),
    latestBuild: builtTree(`${release}-latest`),
  });

test('an older patch release run again moves neither /latest/ nor its series back', () => {
  const pages = pagesDirectory();
  publishRelease(pages, 'v0.5.2');
  publishRelease(pages, 'v0.5.1');
  assert.equal(read(pages, 'latest', 'index.html'), 'v0.5.2-latest');
  assert.equal(read(pages, 'v0.5', 'index.html'), 'v0.5.2');
});

test('patch releases compare as numbers and the same release may be published again', () => {
  const pages = pagesDirectory();
  publishRelease(pages, 'v0.5.9');
  publishRelease(pages, 'v0.5.10');
  assert.equal(read(pages, 'latest', 'index.html'), 'v0.5.10-latest');
  publishTree({ pagesDirectory: pages, release: 'v0.5.10', versionedBuild: builtTree('again'), latestBuild: builtTree('again-latest') });
  assert.equal(read(pages, 'latest', 'index.html'), 'again-latest');
  assert.equal(read(pages, 'v0.5', 'index.html'), 'again');
});

test('a later patch of an older series replaces that series and leaves /latest/', () => {
  const pages = pagesDirectory();
  publishRelease(pages, 'v0.1.0');
  publishRelease(pages, 'v0.2.0');
  publishRelease(pages, 'v0.1.1');
  assert.equal(read(pages, 'v0.1', 'index.html'), 'v0.1.1');
  assert.equal(read(pages, 'latest', 'index.html'), 'v0.2.0-latest');
});

test('publishing main again replaces main and nothing else', () => {
  const pages = pagesDirectory();
  publishTree({ pagesDirectory: pages, release: 'v0.1.0', versionedBuild: builtTree('r1'), latestBuild: builtTree('r1-latest') });
  publishTree({ pagesDirectory: pages, release: 'main', versionedBuild: builtTree('m1') });
  mkdirSync(join(pages, 'main'), { recursive: true });
  publishTree({ pagesDirectory: pages, release: 'main', versionedBuild: builtTree('m2') });
  assert.equal(read(pages, 'main', 'index.html'), 'm2');
  assert.equal(read(pages, 'latest', 'index.html'), 'r1-latest');
});

test('the newest release without a /latest/ build is refused', () => {
  assert.throws(
    () => publishTree({ pagesDirectory: pagesDirectory(), release: 'v0.1.0', versionedBuild: builtTree('r1') }),
    /needs a build for \/latest\//,
  );
});
