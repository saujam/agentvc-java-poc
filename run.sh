#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
mkdir -p "$ROOT/out"
javac --release 17 -d "$ROOT/out" $(find "$ROOT/src" -name '*.java')
java -cp "$ROOT/out" com.agentvc.AgentVcDemo "$@"
