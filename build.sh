#!/bin/sh
# Builds packsync.jar via Gradle wrapper (needs JDK 17+). Output is a single self-contained jar
# with shaded, minimized Bouncy Castle ML-DSA-87 verifier that runs on Java 17+.
# Usage: ./build.sh [--allow-no-keys] [folder]
# If folder/installer.properties, icon, or packsync-keys.json exists (default folder: this one),
# they are baked into packsync.jar. Fails by default if no signing public keys are found unless
# --allow-no-keys is passed explicitly.
set -e
allow_no_keys=0
folder_arg=""
for arg in "$@"; do
    case "$arg" in
        --allow-no-keys) allow_no_keys=1 ;;
        -*) echo "unknown option '$arg'" >&2; exit 2 ;;
        *)
            if [ -n "$folder_arg" ]; then
                echo "usage: $0 [--allow-no-keys] [folder]" >&2
                exit 2
            fi
            folder_arg="$arg"
            ;;
    esac
done

cfg=""
if [ -n "$folder_arg" ]; then
    cfg=$(cd "$folder_arg" && pwd) || { echo "folder '$folder_arg' not found" >&2; exit 1; }
fi
cd "$(dirname "$0")"

set -- -q -PjarName=packsync.jar
if [ -n "$cfg" ]; then
    set -- "$@" "-Ppack=$cfg"
fi
if [ "$allow_no_keys" -eq 1 ]; then
    set -- "$@" -PallowNoKeys=true
fi

./gradlew "$@" clean shadowJar
cp build/libs/packsync.jar packsync.jar
echo "Built $(pwd)/packsync.jar ($(du -h packsync.jar | cut -f1))"
