#!/bin/sh
set -eu

repository="${GITHUB_REPOSITORY:?GITHUB_REPOSITORY names the repository}"
branch="${PAGES_BRANCH:-gh-pages}"
attempts="${PAGES_BUILD_ATTEMPTS:-60}"
interval="${PAGES_BUILD_INTERVAL:-10}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

listing=0
gh api "repos/$repository/pages" > "$work/site.json" 2> "$work/site.err" || listing=$?
if [ "$listing" -ne 0 ]; then
  if grep -q "HTTP 404" "$work/site.err"; then
    echo "::warning title=GitHub Pages is not enabled::The $branch branch is published, but $repository does not serve it yet. Enable Pages (Settings, Pages, Deploy from a branch, $branch, root) and run this workflow again."
    exit 0
  fi
  echo "Could not read the Pages site of $repository:" >&2
  cat "$work/site.err" >&2
  exit 1
fi

build_type="$(jq -r '.build_type // "legacy"' "$work/site.json")"
source_branch="$(jq -r '.source.branch // ""' "$work/site.json")"
if [ "$build_type" != legacy ]; then
  echo "::warning title=GitHub Pages does not deploy from a branch::Pages of $repository builds with $build_type, not from the $branch branch, so nothing here is served. Set the source to Deploy from a branch, $branch, root."
  exit 0
fi
if [ "$source_branch" != "$branch" ]; then
  echo "::warning title=GitHub Pages serves another branch::Pages of $repository serves $source_branch, not $branch, so nothing here is served. Set the source branch to $branch."
  exit 0
fi

expected="$(gh api "repos/$repository/branches/$branch" --jq .commit.sha)"
latest_build() {
  if gh api "repos/$repository/pages/builds/latest" > "$work/build.json" 2> "$work/build.err"; then
    commit="$(jq -r '.commit // ""' "$work/build.json")"
    status="$(jq -r '.status // ""' "$work/build.json")"
  elif grep -q "HTTP 404" "$work/build.err"; then
    commit=""
    status=""
  else
    cat "$work/build.err" >&2
    exit 1
  fi
}

latest_build
if [ "$commit" = "$expected" ] && [ "$status" = built ]; then
  echo "Pages already built $expected."
  exit 0
fi
if [ "$commit" = "$expected" ] && { [ "$status" = queued ] || [ "$status" = building ]; }; then
  echo "Pages is already building $expected."
else
  gh api --method POST "repos/$repository/pages/builds" > /dev/null
  echo "Requested a Pages build of $branch at $expected."
fi

attempt=1
while [ "$attempt" -le "$attempts" ]; do
  latest_build
  if [ "$commit" = "$expected" ]; then
    case "$status" in
      built)
        echo "Pages built $expected."
        exit 0
        ;;
      errored)
        echo "Pages failed to build $expected: $(jq -r '.error.message // "no reason given"' "$work/build.json")" >&2
        exit 1
        ;;
      *) ;;
    esac
  fi
  attempt=$((attempt + 1))
  sleep "$interval"
done
echo "Pages did not finish building $expected after $attempts checks; the latest build is $commit, $status." >&2
exit 1
