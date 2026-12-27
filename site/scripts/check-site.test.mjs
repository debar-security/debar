import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { checkSite } from './check-site.mjs';

const ORIGIN = 'https://debar-security.github.io';

function page({ title = 'Page', description = 'About the page.', canonical, robots = 'noindex', body = '' }) {
  return `<!doctype html><html><head><title>${title}</title>
<meta name="description" content="${description}"/>
<meta property="og:title" content="${title}"/><meta property="og:description" content="${description}"/>
<meta property="og:url" content="${canonical}"/>
<link rel="canonical" href="${canonical}"/>
<meta name="robots" content="${robots}"/></head><body>${body}</body></html>`;
}

function build(pages, extra = {}) {
  const root = mkdtempSync(join(tmpdir(), 'site-check-'));
  const urls = [];
  for (const [path, options] of Object.entries(pages)) {
    const directory = join(root, path);
    mkdirSync(directory, { recursive: true });
    const canonical = `${ORIGIN}/debar/main/${path === '' ? '' : `${path}/`}`;
    writeFileSync(join(directory, 'index.html'), options.html ?? page({ canonical, ...options }));
    urls.push(canonical);
  }
  mkdirSync(join(root, 'pagefind'), { recursive: true });
  writeFileSync(join(root, 'pagefind', 'pagefind.js'), '');
  writeFileSync(join(root, 'pagefind', 'pagefind-entry.json'), '{}');
  const listed = extra.sitemap ?? urls;
  writeFileSync(join(root, 'sitemap-0.xml'), `<urlset>${listed.map((u) => `<url><loc>${u}</loc></url>`).join('')}</urlset>`);
  return root;
}

test('a site whose pages have their tags, links and sitemap passes', () => {
  const root = build({
    '': { body: '<a href="/debar/main/settings/#limits-scan-size">x</a>' },
    settings: { body: '<a id="limits-scan-size"></a><a href="../">up</a>' },
  });
  assert.deepEqual(checkSite(root), []);
});

test('a page without a description is reported', () => {
  const root = build({ '': { description: '' } });
  assert.match(checkSite(root).join('\n'), /no meta description/);
});

test('a page whose canonical address is not its own is reported', () => {
  const root = build({
    '': { html: page({ canonical: `${ORIGIN}/debar/latest/` }) },
  });
  assert.match(checkSite(root).join('\n'), /canonical is/);
});

test('a link to a page that is not built is reported', () => {
  const root = build({ '': { body: '<a href="/debar/main/missing/">x</a>' } });
  assert.match(checkSite(root).join('\n'), /goes nowhere/);
});

test('a link to an anchor that is not on the page is reported', () => {
  const root = build({ '': { body: '<a href="#nothing">x</a>' } });
  assert.match(checkSite(root).join('\n'), /anchor that is not on the page/);
});

test('a built page missing from the sitemap is reported', () => {
  const root = build({ '': {}, settings: {} }, { sitemap: [`${ORIGIN}/debar/main/`] });
  assert.match(checkSite(root).join('\n'), /does not list \/debar\/main\/settings\//);
});

test('a redirect to a page that is not built is reported', () => {
  const root = build({
    '': {},
    old: { html: '<!doctype html><meta http-equiv="refresh" content="0;url=/debar/main/gone/">' },
  });
  assert.match(checkSite(root).join('\n'), /redirects to \/debar\/main\/gone\//);
});

for (const [what, href] of [
  ['a site-root file that is not a known one', '/debar/PRODUCT.md'],
  ['a path climbing out of the site', '../../../PRODUCT.md'],
  ['a page of another version tree', '/debar/latest/nope/'],
  ['a page of a sibling that only starts like the tree', '/debar/main-old/'],
  ['an address outside the site', '/elsewhere/'],
]) {
  test(`a link to ${what} is reported as unverifiable`, () => {
    const root = build({ '': {}, settings: { body: `<a href="${href}">x</a>` } });
    assert.match(checkSite(root).join('\n'), /leaves this version's tree and cannot be verified/);
  });
}

test('links to the site root files the publisher writes pass', () => {
  const root = build({
    '': { body: '<a href="/debar/versions.json">v</a><a href="/debar/sitemap.xml">s</a><a href="/debar/robots.txt">r</a>' },
  });
  assert.deepEqual(checkSite(root), []);
});

test('an unreleased page that links the sitemap is reported', () => {
  const root = build({ '': { body: '<link rel="sitemap" href="/debar/sitemap.xml"/>' } });
  assert.match(checkSite(root).join('\n'), /must not link the sitemap/);
});
