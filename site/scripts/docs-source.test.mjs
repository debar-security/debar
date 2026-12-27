import assert from 'node:assert/strict';
import { test } from 'node:test';
import { listPageIds, pageFromMarkdown, pageIdOf } from '../docs-source.mjs';
import { buildSidebar } from '../navigation.mjs';

test('a folder is served by its README or index page', () => {
  assert.equal(pageIdOf('not-scanned/README.md'), 'not-scanned');
  assert.equal(pageIdOf('reference/settings/index.md'), 'settings');
  assert.equal(pageIdOf('reference/settings/limits.md'), 'settings/limits');
  assert.equal(pageIdOf('index.md'), 'index');
});

test('a page without front matter takes its title and description from its text', () => {
  const page = pageFromMarkdown(
    '# A `7z` archive\n\nDebar reports [the file](../serverless.md#on-gvisor)\nas **not** scanned.\n',
    'not-scanned/a.md',
    '/debar/main',
  );
  assert.equal(page.title, 'A 7z archive');
  assert.equal(page.description, 'Debar reports the file as not scanned.');
  assert.match(page.body, /\]\(\/debar\/main\/serverless\/#on-gvisor\)/);
  assert.doesNotMatch(page.body, /^# /m);
});

test('links leave code as it is and name files outside docs on GitHub', () => {
  const page = pageFromMarkdown(
    '# T\n\n`[a](b.md)` and [specs](../../specs/a.md) and [here](#top) and [all](README.md).\n',
    'beyond-the-reference/a.md',
    '/debar/main',
  );
  assert.match(page.body, /`\[a\]\(b\.md\)`/);
  assert.ok(page.body.includes('[specs](https://github.com/debar-security/debar/blob/main/specs/a.md)'));
  assert.match(page.body, /\[here\]\(#top\)/);
  assert.match(page.body, /\[all\]\(\/debar\/main\/beyond-the-reference\/\)/);
});

test('the sidebar places every page under docs once', () => {
  const placed = [];
  const visit = (items) => items.forEach((item) => (item.items ? visit(item.items) : placed.push(item.slug)));
  visit(buildSidebar());
  assert.deepEqual(placed.sort(), listPageIds());
});

test('a page another change adds is placed without naming it', () => {
  const sidebar = JSON.stringify(buildSidebar([...listPageIds(), 'a-new-guide', 'not-scanned/not-yet/a-new-kind']));
  assert.match(sidebar, /"a-new-guide"/);
  assert.match(sidebar, /"not-scanned\/not-yet\/a-new-kind"/);
});
