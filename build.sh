#!/bin/sh
# Builds packsync.jar (needs JDK 17+ and Maven). Output is a single self-contained jar
# with shaded, minimized Bouncy Castle ML-DSA-87 verifier that runs on Java 17+.
# Usage: ./build.sh [folder]
# If folder/installer.properties, icon, or packsync-keys.json exists (default folder: this one),
# they are baked into packsync.jar.
set -e
if [ -n "$1" ]; then
    cfg=$(cd "$1" && pwd) || { echo "folder '$1' not found" >&2; exit 1; }
fi
cd "$(dirname "$0")"
cfg=${cfg:-$(pwd)}
props="$cfg/installer.properties"
[ -n "$1" ] && [ ! -f "$props" ] && [ ! -f "$cfg/packsync-keys.json" ] && {
    echo "neither $props nor $cfg/packsync-keys.json found" >&2; exit 1;
}

rm -rf build/resources && mkdir -p build/resources

if [ -f "$props" ]; then
    cp "$props" build/resources/packsync-installer.properties
    icon=$(sed -n 's/^[[:space:]]*icon[[:space:]]*[=:][[:space:]]*//p' "$props" | tail -n 1 | sed 's/[[:space:]]*$//')
    if [ -n "$icon" ]; then
        case "$icon" in /*) ;; *) icon="$cfg/$icon" ;; esac
        [ -f "$icon" ] || { echo "$props: icon file '$icon' not found" >&2; exit 1; }
        cp "$icon" build/resources/packsync-icon.png
        echo "Baked in $props and icon $icon"
    else
        echo "Baked in $props (no icon)"
    fi
    keys_prop=$(sed -n 's/^[[:space:]]*keys[[:space:]]*[=:][[:space:]]*//p' "$props" | tail -n 1 | sed 's/[[:space:]]*$//')
fi

keys_file=""
if [ -n "$keys_prop" ]; then
    case "$keys_prop" in /*) keys_file="$keys_prop" ;; *) keys_file="$cfg/$keys_prop" ;; esac
    [ -f "$keys_file" ] || { echo "$props: keys file '$keys_file' not found" >&2; exit 1; }
elif [ -f "$cfg/packsync-keys.json" ]; then
    keys_file="$cfg/packsync-keys.json"
fi

if [ -n "$keys_file" ]; then
    cp "$keys_file" build/resources/packsync-keys.json
    echo "Baked in signing public keys from $keys_file"
fi

mvn -q -DskipTests clean package
cp target/packsync-2.0.0.jar packsync.jar
echo "Built $(pwd)/packsync.jar ($(du -h packsync.jar | cut -f1))"
