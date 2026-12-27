const RELEASE_TAG = /^v(\d+)\.(\d+)\.\d+$/;
const RELEASE_SERIES = /^v(\d+)\.(\d+)$/;

export function seriesOfTag(tag) {
  const match = RELEASE_TAG.exec(tag);
  if (!match) throw new Error(`"${tag}" is not a release tag such as v0.5.2`);
  return `v${match[1]}.${match[2]}`;
}

export function compareReleases(left, right) {
  const [a, b] = [left, right].map((release) => {
    const series = seriesOfTag(release);
    return [series, Number(release.slice(series.length + 1))];
  });
  return compareSeries(a[0], b[0]) || a[1] - b[1];
}

export function compareSeries(left, right) {
  const [a, b] = [left, right].map((series) => {
    const match = RELEASE_SERIES.exec(series);
    if (!match) throw new Error(`"${series}" is not a release series such as v0.5`);
    return [Number(match[1]), Number(match[2])];
  });
  return a[0] - b[0] || a[1] - b[1];
}

if (process.argv[1] === new URL(import.meta.url).pathname && process.argv[2]) {
  process.stdout.write(`${seriesOfTag(process.argv[2])}\n`);
}
