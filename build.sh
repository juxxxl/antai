#!/bin/sh
# Build AntAI: compile against ASM, produce a fat jar with ASM merged in.
# Runs on any JDK >= 17 (--release 17 keeps the output runnable there).
set -e
cd "$(dirname "$0")"

# 1. dependency integrity: the vendored ASM jars must match the pinned digests
command -v sha256sum >/dev/null 2>&1 || { echo "build.sh requires sha256sum" >&2; exit 1; }
(cd lib && sha256sum -c SHA256SUMS)

VERSION=$(cat VERSION 2>/dev/null || echo dev)

# 2. compile: warning-clean on all lint categories
rm -rf build
mkdir -p build/classes
find src -name '*.java' | sort > build/sources.txt
javac --release 17 -Xlint:all -encoding UTF-8 -cp "lib/*" -d build/classes @build/sources.txt

# 3. merge ASM classes into the same tree
for j in lib/*.jar; do
  (cd build/classes && unzip -oq "../../$j" 'org/*')
done

# 4. provenance files shipped inside the fat jar:
#    /VERSION                 -> antai --version
#    /META-INF/licenses/*     -> ASM's BSD-3 notice (required by its license terms)
printf '%s\n' "$VERSION" > build/classes/VERSION
mkdir -p build/classes/META-INF/licenses
cp lib/LICENSE-asm.txt build/classes/META-INF/licenses/LICENSE-asm.txt

# 5. jar it (--date pins entry timestamps so the build is reproducible)
mkdir -p out
printf 'Main-Class: antai.Main\nImplementation-Title: AntAI\nImplementation-Version: %s\n' "$VERSION" > build/manifest.txt
(cd build/classes && jar --create --file ../../out/antai.jar --date=2026-01-01T00:00:00Z --manifest ../manifest.txt .)
echo "built out/antai.jar v$VERSION ($(du -h out/antai.jar | cut -f1))"
