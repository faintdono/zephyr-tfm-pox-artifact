#!/usr/bin/env sh
# Kept so older notes and results/*.meta.txt build commands still run.
# The build lives in tools/poxtools/build.py; use `tools/pox build`.
exec "$(dirname "$0")/pox" build "$@"
