#!/usr/bin/env bash
# Builds reflecthook-agent.jar: a self-contained fat jar (our classes + ASM's,
# merged in) so attaching it is just `-javaagent:reflecthook-agent.jar`, no
# separate classpath entries needed.
set -euo pipefail
cd "$(dirname "$0")"

rm -rf build
mkdir -p build/classes build/merged

# Windows javac/jar want ';' as the classpath separator even under
# git-bash (they're native Windows binaries, not MSYS ones).
javac -cp "lib/asm-9.11.1.jar;lib/asm-commons-9.11.1.jar" -d build/classes $(find src -name "*.java")

# Merge ASM's own classes in first, then ours on top (ours never collide
# with ASM's package names, so order doesn't matter here).
(cd build/merged && jar xf "../../lib/asm-9.11.1.jar")
(cd build/merged && jar xf "../../lib/asm-commons-9.11.1.jar")
cp -r build/classes/* build/merged/
rm -rf build/merged/META-INF

jar cfm reflecthook-agent.jar MANIFEST.MF -C build/merged .
echo "built java-agent/reflecthook-agent.jar"
