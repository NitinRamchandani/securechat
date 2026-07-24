#!/usr/bin/env bash
# Build without a package manager. Needs only a JDK 17 or newer on PATH.
set -euo pipefail

cd "$(dirname "$0")/.."

MAIN_SRC="src/main/java"
TEST_SRC="src/test/java"
OUT="build/classes"
TEST_OUT="build/test-classes"

echo "==> cleaning"
rm -rf build
mkdir -p "$OUT" "$TEST_OUT"

echo "==> compiling main sources"
find "$MAIN_SRC" -name '*.java' > build/main.files
javac -Xlint:all -d "$OUT" @build/main.files

echo "==> compiling tests"
find "$TEST_SRC" -name '*.java' > build/test.files
javac -Xlint:all -cp "$OUT" -d "$TEST_OUT" @build/test.files

echo "==> packaging"
jar --create --file build/securechat.jar \
    --main-class com.securechat.server.ChatServer \
    -C "$OUT" .

echo
echo "Built build/securechat.jar"
echo
echo "  server:  java -cp $OUT com.securechat.server.ChatServer"
echo "  client:  java -cp $OUT com.securechat.client.ConsoleClient --user alice"
echo "  tests:   java -cp $OUT:$TEST_OUT com.securechat.TestSuite"
