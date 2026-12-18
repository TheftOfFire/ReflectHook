#!/usr/bin/env bash
# Downloads the two ASM jars the agent is built against into lib/ (not
# committed: they're Maven Central's, not ours to vendor) and checks each
# against a pinned SHA-256, so a tampered or corrupted download can never
# end up inside a release.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p lib

fetch() {  # name sha256
  local name="$1" want="$2" jar="lib/$1-9.11.1.jar"
  if [ ! -f "$jar" ]; then
    curl -sSfL "https://repo1.maven.org/maven2/org/ow2/asm/$name/9.11.1/$name-9.11.1.jar" -o "$jar"
  fi
  local got
  got=$(sha256sum "$jar" | cut -d' ' -f1)
  if [ "$got" != "$want" ]; then
    echo "checksum mismatch for $jar: expected $want, got $got" >&2
    rm -f "$jar"
    exit 1
  fi
  echo "ok: $jar"
}

fetch asm          ae4e6e10d59d0a1500317764b21881ad883f8550e33c66e6142f7032c6fb566c
fetch asm-commons  6a5095ec53726156a78b2cd2efd45bc4e877754eca7c234f61224a53d6bfa661
