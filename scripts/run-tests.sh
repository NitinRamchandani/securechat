#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d build/classes ] || ./scripts/build.sh
java -cp build/classes:build/test-classes com.securechat.TestSuite "$@"
