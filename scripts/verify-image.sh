#!/usr/bin/env bash
# Build the container image and prove the deployed artefact actually works: it migrates, serves
# /api/v1/health together with the embedded UI, and runs as an unprivileged user.
#
# Needs Docker and network access to pull the base images. CI runs the same steps in the `image`
# job, so a local run and the pipeline agree on what "the image works" means.
#
#     scripts/verify-image.sh [image-tag]
set -euo pipefail

IMAGE="${1:-threat-forge:local}"
CONTAINER="threat-forge-verify"
PORT="${PORT:-18080}"

cd "$(dirname "$0")/.."

cleanup() {
  docker rm --force "$CONTAINER" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> building $IMAGE"
docker build --tag "$IMAGE" .

echo "==> migrating inside the image"
docker run --rm "$IMAGE" migrate

echo "==> serving on 127.0.0.1:$PORT"
cleanup
docker run --detach --name "$CONTAINER" --publish "$PORT:8080" "$IMAGE" >/dev/null

ready=0
for _ in $(seq 1 30); do
  if curl --fail --silent "http://127.0.0.1:$PORT/api/v1/health" >/dev/null; then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" != "1" ]; then
  docker logs "$CONTAINER" >&2 || true
  echo "the server never answered /api/v1/health" >&2
  exit 1
fi

curl --fail --silent "http://127.0.0.1:$PORT/" | grep -q '<div' || {
  echo "the embedded UI was not served" >&2
  exit 1
}

uid="$(docker run --rm --entrypoint id "$IMAGE" -u)"
if [ "$uid" = "0" ]; then
  echo "the container runs as root" >&2
  exit 1
fi

echo "==> image OK: migrated, served the API and the embedded UI, ran as uid $uid"
