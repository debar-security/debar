import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, posix } from 'node:path';
import { docsVersion } from '../version.mjs';

const REDIRECT_STUB = /http-equiv="refresh"/;
const SITE_ROOT_FILES = ['versions.json', 'sitemap.xml', 'robots.txt'].map((file) => `${docsVersion.siteRoot}/${file}`);

function htmlFilesUnder(folder) {
  const files = [];
  for (const entry of readdirSync(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) {
      if (entry.name !== 'pagefind') files.push(...htmlFilesUnder(path));
    } else if (entry.name.endsWith('.html')) files.push(path);
  }
  return files;
}

function urlPathOf(builtDirectory, file) {
  const inside = file.slice(builtDirectory.length).split('\\').join('/');
  const directory = inside.replace(/index\.html$/, '');
  return `${docsVersion.base}${directory}`;
}

function attributeValues(html, tag, attribute) {
  const values = [];
  for (const match of html.matchAll(new RegExp(`<${tag}\\b[^>]*>`, 'g'))) {
    const found = new RegExp(`\\b${attribute}="([^"]*)"`).exec(match[0]);
    if (found) values.push(found[1]);
  }
  return values;
}

function metaContent(html, key, name) {
  for (const match of html.matchAll(/<meta\b[^>]*>/g)) {
    if (new RegExp(`\\b${key}="${name}"`).test(match[0])) {
      return /\bcontent="([^"]*)"/.exec(match[0])?.[1] ?? '';
    }
  }
  return null;
}

function idsOf(html) {
  return new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]));
}

export function checkSite(builtDirectory) {
  const problems = [];
  const report = (where, what) => problems.push(`${where}: ${what}`);

  const pages = new Map();
  for (const file of htmlFilesUnder(builtDirectory)) {
    const html = readFileSync(file, 'utf8');
    pages.set(urlPathOf(builtDirectory, file), { file, html, redirect: REDIRECT_STUB.test(html) });
  }
  if (!pages.has(`${docsVersion.base}/`)) report(docsVersion.base, 'the version has no first page');

  const canonicalBase = docsVersion.isUnreleased ? docsVersion.base : docsVersion.latestBase;
  const documentPages = [...pages].filter(([path, page]) => !page.redirect && !path.endsWith('/404.html') && !path.endsWith('/404/'));

  for (const [path, page] of documentPages) {
    const title = /<title>([^<]*)<\/title>/.exec(page.html)?.[1]?.trim();
    if (!title) report(path, 'no title');
    if (!metaContent(page.html, 'name', 'description')) report(path, 'no meta description');
    for (const property of ['og:title', 'og:description', 'og:url']) {
      if (!metaContent(page.html, 'property', property)) report(path, `no ${property}`);
    }
    const canonicalLinks = (page.html.match(/<link\b[^>]*rel="canonical"[^>]*>/g) ?? []).map(
      (tag) => /href="([^"]*)"/.exec(tag)?.[1],
    );
    const expected = `${docsVersion.origin}${canonicalBase}${path.slice(docsVersion.base.length)}`;
    if (canonicalLinks.length !== 1) report(path, `${canonicalLinks.length} canonical links, not 1`);
    else if (canonicalLinks[0] !== expected) report(path, `canonical is ${canonicalLinks[0]}, expected ${expected}`);
    const sitemapLinks = (page.html.match(/<link\b[^>]*rel="sitemap"[^>]*>/g) ?? []).length;
    if (docsVersion.isUnreleased && sitemapLinks > 0) report(path, 'an unreleased page must not link the sitemap');
    if (!docsVersion.isUnreleased && sitemapLinks !== 1) report(path, `${sitemapLinks} sitemap links, not 1`);
    if (docsVersion.isUnreleased && !metaContent(page.html, 'name', 'robots')?.includes('noindex')) {
      report(path, 'an unreleased page must say noindex');
    }
    if (!docsVersion.isUnreleased && metaContent(page.html, 'name', 'robots')?.includes('noindex')) {
      report(path, 'a released page must not say noindex');
    }
  }

  const insideBase = (urlPath) => urlPath === docsVersion.base || urlPath.startsWith(`${docsVersion.base}/`);

  const known = (urlPath) => {
    const withoutHash = urlPath.split('#')[0];
    if (pages.has(withoutHash)) return pages.get(withoutHash);
    if (!insideBase(withoutHash)) return undefined;
    const file = join(builtDirectory, withoutHash.slice(docsVersion.base.length));
    return existsSync(file) && statSync(file).isFile() ? { asset: true } : undefined;
  };

  for (const [path, page] of pages) {
    for (const [tag, attribute] of [['a', 'href'], ['link', 'href'], ['script', 'src'], ['img', 'src']]) {
      for (const value of attributeValues(page.html, tag, attribute)) {
        if (/^([a-z][a-z0-9+.-]*:|\/\/)/i.test(value) || value === '') continue;
        const [pathPart, hash] = value.split('#');
        const target = pathPart === '' ? path : posix.resolve(path.endsWith('/') ? path : posix.dirname(path), pathPart);
        const resolved = pathPart.endsWith('/') && !target.endsWith('/') ? `${target}/` : target;
        if (!insideBase(resolved)) {
          if (!SITE_ROOT_FILES.includes(resolved)) {
            report(path, `link ${value} leaves this version's tree and cannot be verified from its build`);
          }
          continue;
        }
        const found = known(resolved);
        if (!found) {
          report(path, `link ${value} goes nowhere`);
        } else if (hash && found.html && hash !== '_top' && !idsOf(found.html).has(decodeURIComponent(hash))) {
          report(path, `link ${value} names an anchor that is not on the page`);
        }
      }
    }
  }

  const sitemapFile = join(builtDirectory, 'sitemap-0.xml');
  if (!existsSync(sitemapFile)) {
    report('sitemap-0.xml', 'missing');
  } else {
    const listed = [...readFileSync(sitemapFile, 'utf8').matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
    const listedPaths = new Set(listed.map((url) => url.slice(docsVersion.origin.length)));
    for (const path of listedPaths) if (!pages.has(path)) report('sitemap-0.xml', `lists ${path}, which is not built`);
    for (const [path] of documentPages) if (!listedPaths.has(path)) report('sitemap-0.xml', `does not list ${path}`);
  }

  for (const required of ['pagefind/pagefind.js', 'pagefind/pagefind-entry.json']) {
    if (!existsSync(join(builtDirectory, required))) report(required, 'the search index is missing');
  }

  for (const [path, page] of pages) {
    if (!page.redirect) continue;
    const target = /url=([^"]+)"/.exec(page.html)?.[1];
    if (!target || !known(target)) report(path, `redirects to ${target}, which is not built`);
  }

  return problems;
}

if (process.argv[1] === new URL(import.meta.url).pathname) {
  const builtDirectory = process.argv[2];
  if (!builtDirectory) {
    console.error('usage: check-site.mjs BUILT_DIRECTORY');
    process.exit(2);
  }
  const problems = checkSite(builtDirectory.replace(/\/+$/, ''));
  if (problems.length > 0) {
    console.error(problems.join('\n'));
    console.error(`${problems.length} problem(s) in ${builtDirectory}`);
    process.exit(1);
  }
  console.log(`${builtDirectory}: every page has its title, description, canonical address and Open Graph tags; links, anchors, redirects, sitemap and search index hold`);
}
