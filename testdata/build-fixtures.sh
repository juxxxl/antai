#!/bin/sh
# Build the AntAI testdata jars from the MIT-licensed fixture sources in src/.
# Deterministic given the same JDK: fixed entry timestamps, fixed manifest order.
# Output: testdata/jars/{demo.jar,mr.jar,signed.jar} + testdata/jars/testkeystore.p12
# The committed jars in testdata/jars/ are the product of this script; run it
# only when the fixture sources change.
set -e
cd "$(dirname "$0")"
J17="--release 17"
rm -rf work jars
mkdir -p work classes jars

# --- shared keystore for the signed fixture (test-only secret, committed) ---
keytool -genkeypair -alias fixture -keyalg RSA -keysize 2048 \
        -dname "CN=AntAI Testdata Fixture, O=test, C=US" \
        -validity 3650 -storetype PKCS12 \
        -keystore jars/testkeystore.p12 -storepass changeit >/dev/null 2>&1 || {
  echo "keytool genkeypair failed" >&2; exit 1; }

# ---------------------------------------------------------------- demo.jar
# Fabric mod: Serializable+mixin+refmap, object-form entrypoints, depends,
# non-ASCII strings in fabric.mod.json and lang JSON.
javac $J17 -d classes/demo $(find src/demo -name '*.java')
cp -r src/demo/res/* classes/demo/
(cd classes/demo && jar --create --date '2026-01-01T00:00:00Z' \
    --file ../../jars/demo.jar .)
rm -rf classes/demo

# ------------------------------------------------------------------ mr.jar
# Multi-release jar: com.mr.Base for the base class + a Java-17 override
# under META-INF/versions/17/, Main-Class runner, Multi-Release: true.
javac --release 11 -d classes/mrbase src/mr/com/mr/*.java
javac $J17 -d classes/mr17 src-mr17/com/mr/Base.java
printf 'Multi-Release: true\nMain-Class: com.mr.Runner\n' > work/mr.mf
mkdir -p classes/mr/META-INF/versions/17
cp -r classes/mrbase/* classes/mr/
cp classes/mr17/com/mr/Base.class classes/mr/META-INF/versions/17/Base.class.tmp
mkdir -p classes/mr/META-INF/versions/17/com/mr
mv classes/mr/META-INF/versions/17/Base.class.tmp classes/mr/META-INF/versions/17/com/mr/Base.class
(cd classes/mr && jar --create --date '2026-01-01T00:00:00Z' \
    --manifest ../../work/mr.mf --file ../../jars/mr.jar .)
rm -rf classes/mr classes/mrbase classes/mr17

# -------------------------------------------------------------- signed.jar
# Signed jar with manifest attributes that must survive hardening
# (Class-Path, Automatic-Module-Name survive signature stripping).
javac $J17 -d classes/signed $(find src/signed -name '*.java')
printf 'Main-Class: com.sign.App\nClass-Path: lib/dep.jar\nAutomatic-Module-Name: com.example.demo.app\n' > work/signed.mf
(cd classes/signed && jar --create --date '2026-01-01T00:00:00Z' \
    --manifest ../../work/signed.mf --file ../../jars/signed-unsigned.jar .)
jarsigner -keystore jars/testkeystore.p12 -storepass changeit \
          -digestalg SHA-256 -sigalg SHA256withRSA \
          jars/signed-unsigned.jar fixture
mv jars/signed-unsigned.jar jars/signed.jar
rm -rf classes/signed work

ls -l jars/
