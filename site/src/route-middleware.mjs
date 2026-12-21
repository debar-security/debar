import { defineRouteMiddleware } from '@astrojs/starlight/route-data';
import { docsVersion } from '../version.mjs';

const REMOVED_FROM_HEAD = new Set(['canonical', 'sitemap']);

function pathInsideTree(pathname) {
  return pathname.startsWith(docsVersion.base) ? pathname.slice(docsVersion.base.length) : pathname;
}

function isOpenGraphUrl(entry) {
  return entry.tag === 'meta' && entry.attrs?.property === 'og:url';
}

export const onRequest = defineRouteMiddleware((context) => {
  const route = context.locals.starlightRoute;
  const insideTree = pathInsideTree(context.url.pathname);
  const canonicalBase = docsVersion.isUnreleased ? docsVersion.base : docsVersion.latestBase;
  const canonical = `${docsVersion.origin}${canonicalBase}${insideTree}`;

  route.head = route.head
    .filter((entry) => !(entry.tag === 'link' && REMOVED_FROM_HEAD.has(entry.attrs?.rel)))
    .filter((entry) => !isOpenGraphUrl(entry));

  route.head.push(
    { tag: 'link', attrs: { rel: 'canonical', href: canonical } },
    { tag: 'meta', attrs: { property: 'og:url', content: canonical } },
  );
  if (docsVersion.isUnreleased) {
    route.head.push({ tag: 'meta', attrs: { name: 'robots', content: 'noindex' } });
  } else {
    route.head.push({ tag: 'link', attrs: { rel: 'sitemap', href: `${docsVersion.siteRoot}/sitemap.xml` } });
  }
});
