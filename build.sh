#!/bin/sh
# Build AntAI: compile against ASM, produce a fat jar with ASM merged in.
set -e
cd "$(dirname "$0")"
rm -rf build
mkdir -p build/classes
find src -name '*.java' > build/sources.txt
javac -nowarn -encoding UTF-8 -cp "lib/*" -d build/classes @build/sources.txt

# merge ASM classes + ours into one tree, then jar it
for j in lib/*.jar; do
  (cd build/classes && unzip -oq "../../$j" 'org/*')
done
mkdir -p out
printf 'Main-Class: antai.Main\n' > build/manifest.txt
(cd build/classes && jar cfm ../../out/antai.jar ../manifest.txt .)
echo "built out/antai.jar ($(du -h out/antai.jar | cut -f1))"
