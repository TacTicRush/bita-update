#!/usr/bin/env bash
# Workflow-only; no signing credentials or publication.
set -euo pipefail
out=$(realpath -m "${1:?new xdelta work directory}")
mkdir "$out"
cd "$out"
curl --fail --location --retry 3 https://codeload.github.com/jmacd/xdelta/tar.gz/refs/tags/v3.2.2 -o source.tgz
echo '995319ccb7fe721a523fb3142376f5813093685b1cc302d07018ca97d2584af2  source.tgz' | sha256sum --check
tar -xzf source.tgz
cmake -S xdelta-3.2.2/xdelta3 -B encoder -DCMAKE_BUILD_TYPE=Release \
  -DXD3_BUILD_TESTS=OFF -DXD3_LIB_LZMA=OFF -DXD3_LZMA_MODE=off -DXD3_ARMOR=OFF
cmake --build encoder --parallel 2 --target xdelta3
test -x encoder/xdelta3
