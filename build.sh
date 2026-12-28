#!/bin/sh
# Builds packsync-core.jar (updatable runner) and packsync.jar (immutable bootstrapper) via Gradle wrapper (JDK 17+).
# Both JARs contain their own independently shaded & relocated Bouncy Castle ML-DSA-87 verifier.
# Usage: ./build.sh [--allow-no-keys] [--root <packsync-root.json>] [folder]
# If folder/installer.properties, icon, packsync-root.json, or packsync-keys.json exists (default folder: this one),
# they are baked into packsync.jar. Fails by default if no root or signing public keys are found unless
# --allow-no-keys is passed explicitly.
set -e
allow_no_keys=0
allow_legacy_keys=0
root_arg=""
folder_arg=""
while [ $# -gt 0 ]; do
    case "$1" in
        --allow-no-keys) allow_no_keys=1; shift ;;
        --allow-legacy-keys) allow_legacy_keys=1; shift ;;
        --root)
            [ $# -ge 2 ] || { echo "missing value for --root" >&2; exit 2; }
            root_arg="$2"; shift 2 ;;
        -*) echo "unknown option '$1'" >&2; exit 2 ;;
        *)
            if [ -n "$folder_arg" ]; then
                echo "usage: $0 [--allow-no-keys] [--root <file>] [folder]" >&2
                exit 2
            fi
            folder_arg="$1"; shift ;;
    esac
done

cfg=""
if [ -n "$folder_arg" ]; then
    cfg=$(cd "$folder_arg" && pwd) || { echo "folder '$folder_arg' not found" >&2; exit 1; }
fi
if [ -n "$root_arg" ]; then
    root_abs=$(cd "$(dirname "$root_arg")" && pwd)/$(basename "$root_arg")
else
    root_abs=""
fi
cd "$(dirname "$0")"

set -- -q -PjarName=packsync.jar
if [ -n "$cfg" ]; then
    set -- "$@" "-Ppack=$cfg"
fi
if [ -n "$root_abs" ]; then
    set -- "$@" "-Proot=$root_abs"
fi
if [ "$allow_no_keys" -eq 1 ]; then
    set -- "$@" -PallowNoKeys=true
fi
if [ "$allow_legacy_keys" -eq 1 ]; then
    set -- "$@" -PallowLegacyKeys=true
fi

./gradlew "$@" clean shadowJar
cp build/libs/packsync-core.jar packsync-core.jar
cp build/libs/packsync.jar packsync.jar
echo "Built $(pwd)/packsync-core.jar ($(du -h packsync-core.jar | cut -f1))"
echo "Built $(pwd)/packsync.jar ($(du -h packsync.jar | cut -f1))"
