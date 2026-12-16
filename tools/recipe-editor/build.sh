#!/usr/bin/env bash
# Rebuild Foggia-recipe-editor.html from the pack's mods folder.
# Usage: ./build.sh [mods_dir] [vanilla_client_extra_jar]
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
MODS="${1:-$HERE/../../Foggia/mods}"
VAN="${2:-$(ls ~/.local/share/PrismLauncher/libraries/net/minecraft/client/1.20.1-*/client-1.20.1-*-extra.jar | head -1)}"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
python3 -I "$HERE/extract.py" "$MODS" "$VAN" "$WORK"
python3 -I - "$HERE/template.html" "$WORK" "$HERE/Foggia-recipe-editor.html" <<'EOF'
import sys, base64, os
tpl, work, out = sys.argv[1:]
data = open(os.path.join(work, 'data.json')).read().replace('</', '<\\/')
atlas = 'data:image/png;base64,' + base64.b64encode(open(os.path.join(work, 'atlas.png'), 'rb').read()).decode()
html = open(tpl).read().replace('__DATA__', data, 1).replace('__ATLAS__', atlas, 1)
open(out, 'w').write(html)
print('wrote', out, f'{len(html)/1e6:.1f} MB')
EOF
