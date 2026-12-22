#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
  echo "usage: publish-to-pages-branch.sh SITE_DIRECTORY (environment: DEPLOY_REMOTE, DEPLOY_TOKEN, DEPLOY_BRANCH, DEPLOY_MESSAGE)" >&2
  exit 2
fi
site="$1"
remote="${DEPLOY_REMOTE:?DEPLOY_REMOTE names the repository to publish to}"
branch="${DEPLOY_BRANCH:-gh-pages}"
message="${DEPLOY_MESSAGE:-Publish the release goals}"
folder=goals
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

without_generation_time() {
  jq --sort-keys 'del(.generatedAt)' "$1"
}

unchanged() {
  [ -f "$pages/$folder/snapshot.json" ] || return 1
  [ -f "$pages/$folder/index.html" ] || return 1
  cmp -s "$site/index.html" "$pages/$folder/index.html" || return 1
  [ "$(without_generation_time "$site/snapshot.json")" = "$(without_generation_time "$pages/$folder/snapshot.json")" ]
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

  if unchanged; then
    echo "The $branch branch already holds these goals."
    exit 0
  fi
  rm -rf "${pages:?}/$folder"
  mkdir -p "$pages/$folder"
  cp -R "$site/." "$pages/$folder/"

  git -C "$pages" add --all -- "$folder"
  if git -C "$pages" diff --cached --quiet; then
    echo "The $branch branch already holds these goals."
    exit 0
  fi
  git -C "$pages" -c user.name="github-actions[bot]" \
    -c user.email="41898282+github-actions[bot]@users.noreply.github.com" \
    commit --quiet --message "$message"
  if git_with_credentials -C "$pages" push --quiet origin "HEAD:refs/heads/$branch"; then
    echo "Published the goals to $branch."
    exit 0
  fi
  echo "The $branch branch moved while publishing; trying again." >&2
  attempt=$((attempt + 1))
  sleep 5
done
echo "Could not publish to $branch after 5 attempts." >&2
exit 1
