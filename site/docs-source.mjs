import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, posix, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const docsDirectory = join(dirname(fileURLToPath(import.meta.url)), '..', 'docs');

const GENERATED_REFERENCE_FOLDER = 'reference/';
const FOLDER_PAGES = ['index', 'README'];
const LONGEST_DESCRIPTION = 200;
const OUTSIDE_THE_SITE = 'https://github.com/debar-security/debar/blob/main/';
const CODE = /(^```[\s\S]*?^```|`[^`\n]*`)/m;
const NOT_A_PARAGRAPH = /^(#|```|\||[-*+] |\d+\. |>|<)/;

export function pageIdOf(pathUnderDocs) {
  const withoutExtension = pathUnderDocs.split(sep).join('/').replace(/\.md$/, '');
  const withoutFolder = withoutExtension.startsWith(GENERATED_REFERENCE_FOLDER)
    ? withoutExtension.slice(GENERATED_REFERENCE_FOLDER.length)
    : withoutExtension;
  const name = posix.basename(withoutFolder);
  if (!FOLDER_PAGES.includes(name)) return withoutFolder;
  const folder = posix.dirname(withoutFolder);
  return folder === '.' ? 'index' : folder;
}

export function listPageFiles() {
  const files = [];
  const walk = (folder) => {
    for (const entry of readdirSync(folder, { withFileTypes: true })) {
      const path = join(folder, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.name.endsWith('.md')) files.push(relative(docsDirectory, path).split(sep).join('/'));
    }
  };
  walk(docsDirectory);
  return files.sort();
}

export function listPageIds() {
  return listPageFiles().map(pageIdOf).sort();
}

export function hasFrontMatter(text) {
  return /^---\r?\n/.test(text);
}

export function readPage(pathUnderDocs) {
  return readFileSync(join(docsDirectory, pathUnderDocs), 'utf8');
}

function plainText(markdown) {
  return markdown
    .replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/(\*\*|__)(.+?)\1/g, '$2')
    .replace(/`/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function shortened(text) {
  if (text.length <= LONGEST_DESCRIPTION) return text;
  const cut = text.slice(0, LONGEST_DESCRIPTION);
  return `${cut.slice(0, cut.lastIndexOf(' '))} …`;
}

function addressOf(target, pathUnderDocs, base) {
  if (/^([a-z][a-z0-9+.-]*:|\/|#)/i.test(target)) return target;
  const [path, hash] = target.split('#');
  const fromRepository = posix.join('docs', posix.dirname(pathUnderDocs), path);
  const anchor = hash ? `#${hash}` : '';
  if (!fromRepository.startsWith('docs/') || !fromRepository.endsWith('.md')) {
    return `${OUTSIDE_THE_SITE}${fromRepository}${anchor}`;
  }
  const id = pageIdOf(fromRepository.slice('docs/'.length));
  return `${base}/${id === 'index' ? '' : `${id}/`}${anchor}`;
}

function withPageAddresses(markdown, pathUnderDocs, base) {
  return markdown
    .split(CODE)
    .map((part, index) =>
      index % 2 === 1
        ? part
        : part.replace(/\]\(([^)\s]+)\)/g, (_, target) => `](${addressOf(target, pathUnderDocs, base)})`),
    )
    .join('');
}

export function pageFromMarkdown(markdown, pathUnderDocs, base) {
  const heading = /^# (.+)$/m.exec(markdown);
  const title = heading ? plainText(heading[1]) : posix.basename(pageIdOf(pathUnderDocs)).replaceAll('-', ' ');
  const body = heading ? markdown.slice(0, heading.index) + markdown.slice(heading.index + heading[0].length) : markdown;
  const paragraph = body
    .split(/\r?\n\s*\r?\n/)
    .map((block) => block.trim())
    .find((block) => block !== '' && !NOT_A_PARAGRAPH.test(block));
  return {
    title,
    description: paragraph ? shortened(plainText(paragraph)) : title,
    body: withPageAddresses(body, pathUnderDocs, base),
  };
}
