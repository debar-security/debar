#!/bin/sh
# Adds one version's built documentation to the branch GitHub Pages serves, keeping every other version as it is.
# usage: deploy-to-pages-branch.sh VERSION VERSIONED_BUILD [LATEST_BUILD]
# environment: DEPLOY_REMOTE (the repository's URL), DEPLOY_TOKEN (optional), DEPLOY_BRANCH (default gh-pages),
#              DEPLOY_MESSAGE (the commit message)
set -eu

version="$1"
versioned_build="$2"
latest_build="${3:-}"
remote="${DEPLOY_REMOTE:?DEPLOY_REMOTE names the repository to publish to}"
branch="${DEPLOY_BRANCH:-gh-pages}"
message="${DEPLOY_MESSAGE:-Publish the $version documentation}"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

git_with_credentials() {
  if [ -n "${DEPLOY_TOKEN:-}" ]; then
    header="AUTHORIZATION: basic $(printf 'x-access-token:%s' "$DEPLOY_TOKEN" | base64 | tr -d '\n')"
    GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=http.extraheader GIT_CONFIG_VALUE_0="$header" git "$@"
  else
    git "$@"
  fi
}

attempt=1
while [ "$attempt" -le 5 ]; do
  pages="$work/pages-$attempt"
  listing=0
  git_with_credentials ls-remote --exit-code --heads "$remote" "$branch" >/dev/null || listing=$?
  case "$listing" in
    0)
      git_with_credentials clone --quiet --depth 1 --branch "$branch" "$remote" "$pages"
      ;;
    2)
      git init --quiet --initial-branch "$branch" "$pages"
      git -C "$pages" remote add origin "$remote"
      ;;
    *)
      echo "Could not list the branches of $remote (git exit $listing); not publishing." >&2
      exit 1
      ;;
  esac

  if [ -n "$latest_build" ]; then
    node "$here/publish-tree.mjs" --pages "$pages" --version "$version" \
      --versioned-build "$versioned_build" --latest-build "$latest_build"
  else
    node "$here/publish-tree.mjs" --pages "$pages" --version "$version" \
      --versioned-build "$versioned_build"
  fi

  git -C "$pages" add --all
  if git -C "$pages" diff --cached --quiet; then
    echo "The $branch branch already holds this documentation."
    exit 0
  fi
  git -C "$pages" -c user.name="github-actions[bot]" \
    -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
    commit --quiet --message "$message"
  if git_with_credentials -C "$pages" push --quiet origin "HEAD:refs/heads/$branch"; then
    echo "Published the $version documentation to $branch."
    exit 0
  fi
  echo "The $branch branch moved while publishing; trying again." >&2
  attempt=$((attempt + 1))
  sleep 5
done
echo "Could not publish to $branch after 5 attempts." >&2
exit 1
