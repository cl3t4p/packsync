#!/bin/sh
# Builds packsync.jar (needs a JDK 17+). Output runs on Java 17+, i.e. Minecraft 1.18+.
# Usage: ./build.sh [folder]
# If folder/installer.properties exists (default folder: this one; copy installer.properties.example), its defaults
# and icon (path relative to that folder) are baked into the jar.
set -e
if [ -n "$1" ]; then
    cfg=$(cd "$1" && pwd) || { echo "folder '$1' not found" >&2; exit 1; }
fi
cd "$(dirname "$0")"
cfg=${cfg:-$(pwd)}
props="$cfg/installer.properties"
[ -n "$1" ] && [ ! -f "$props" ] && { echo "$props not found" >&2; exit 1; }
rm -rf build && mkdir -p build/classes
javac --release 17 -encoding UTF-8 -d build/classes $(find src -name '*.java')
if [ -f "$props" ]; then
    cp "$props" build/classes/packsync-installer.properties
    icon=$(sed -n 's/^[[:space:]]*icon[[:space:]]*[=:][[:space:]]*//p' "$props" | tail -n 1 | sed 's/[[:space:]]*$//')
    if [ -n "$icon" ]; then
        case "$icon" in /*) ;; *) icon="$cfg/$icon" ;; esac
        [ -f "$icon" ] || { echo "$props: icon file '$icon' not found" >&2; exit 1; }
        cp "$icon" build/classes/packsync-icon.png
        echo "Baked in $props and icon $icon"
    else
        echo "Baked in $props (no icon)"
    fi
fi
jar --create --file packsync.jar --manifest MANIFEST.MF -C build/classes .
echo "Built $(pwd)/packsync.jar"
