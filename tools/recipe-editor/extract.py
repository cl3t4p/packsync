"""Scan a Forge modpack's jars (+ vanilla) and write data.json + atlas.png for the datapack editor."""
import zipfile, json, os, re, sys, io, collections, hashlib
from PIL import Image
MODS, VAN, OUTDIR = sys.argv[1], sys.argv[2], sys.argv[3]
items = {}; names = {}; tags = set(); recipes = {}; modnames = {}; models = {}; texfiles = {}
def loadjson(b):
    s = b.decode('utf-8-sig', 'ignore')
    for t in (s, re.sub(r'^\s*//.*$', '', s, flags=re.M)):
        try: return json.loads(t)
        except Exception: pass
def scan(z, src):
    nl = z.namelist()
    for n in nl:
        if not n.endswith(('.json', '.png')): continue
        m = re.match(r'assets/([^/]+)/models/((?:item|block)/.+)\.json$', n)
        if m:
            d = loadjson(z.read(n))
            if isinstance(d, dict): models.setdefault(f'{m[1]}:{m[2]}', d)
            if m[2].startswith('item/'): items.setdefault(f'{m[1]}:{m[2][5:]}', src)
            continue
        m = re.match(r'assets/([^/]+)/textures/(.+)\.png$', n)
        if m: texfiles.setdefault(f'{m[1]}:{m[2]}', (z, n)); continue
        m = re.match(r'assets/([^/]+)/lang/en_us\.json$', n)
        if m:
            d = loadjson(z.read(n))
            if isinstance(d, dict):
                for k, v in d.items():
                    mm = re.match(r'(item|block)\.([^.]+)\.([^.]+)$', k)
                    if mm and isinstance(v, str): names.setdefault(f'{mm[2]}:{mm[3]}', v)
            continue
        m = re.match(r'data/([^/]+)/tags/items/(.+)\.json$', n)
        if m: tags.add(f'{m[1]}:{m[2]}'); continue
        m = re.match(r'data/([^/]+)/recipes/(.+)\.json$', n)
        if m:
            d = loadjson(z.read(n))
            if isinstance(d, dict): recipes[f'{m[1]}:{m[2]}'] = d
    if 'META-INF/mods.toml' in nl:
        t = z.read('META-INF/mods.toml').decode('utf-8', 'ignore')
        for mid, dn in re.findall(r'modId\s*=\s*"([^"]+)"[\s\S]*?displayName\s*=\s*"([^"]+)"', t):
            modnames.setdefault(mid, dn)
    for n in nl:
        if n.startswith('META-INF/jarjar/') and n.endswith('.jar'):
            try: scan(zipfile.ZipFile(io.BytesIO(z.read(n))), src)
            except Exception: pass
scan(zipfile.ZipFile(VAN), 'minecraft'); modnames['minecraft'] = 'Minecraft'; modnames['forge'] = 'Forge'
for f in sorted(os.listdir(MODS)):
    if f.endswith('.jar'):
        try: scan(zipfile.ZipFile(os.path.join(MODS, f)), f)
        except Exception as e: print('skip', f, e)

# ---- recipe filtering: drop those whose forge conditions fail in this pack
loaded = set(modnames)
def cond_ok(c):
    t = c.get('type', '')
    if t == 'forge:mod_loaded': return c.get('modid') in loaded
    if t == 'forge:not': return not cond_ok(c.get('value', {}))
    if t == 'forge:and': return all(cond_ok(x) for x in c.get('values', []))
    if t == 'forge:or': return any(cond_ok(x) for x in c.get('values', []))
    if t == 'forge:false': return False
    return True
kept = {k: v for k, v in recipes.items() if all(cond_ok(c) for c in v.get('conditions', []) if isinstance(c, dict))}
for v in kept.values(): v.pop('conditions', None)
print('recipes', len(recipes), '->', len(kept))

# ---- icons: resolve item model -> texture
def ref(s, ns_default='minecraft'):
    return s if ':' in s else f'{ns_default}:{s}'
def resolve_tex(mid, depth=0):
    tex = {}; parent = None; m = models.get(mid)
    while m is not None and depth < 12:
        for k, v in (m.get('textures') or {}).items(): tex.setdefault(k, v)
        p = m.get('parent'); depth += 1
        if not p: break
        p = ref(p); parent = p
        m = models.get(p)
    def get(k, n=0):
        v = tex.get(k)
        while isinstance(v, str) and v.startswith('#') and n < 8: v = tex.get(v[1:]); n += 1
        return v
    for k in ('layer0', 'all', 'top', 'front', 'side', 'texture', 'end', 'cross', 'plant', 'wool', 'pattern', 'particle'):
        v = get(k)
        if isinstance(v, str): return ref(v)
    return None
order = sorted(items, key=lambda i: (i.split(':')[0] != 'minecraft', i))
icon_of = {}; tiles = []; hashidx = {}
for iid in order:
    t = resolve_tex(f'{iid.split(":")[0]}:item/{iid.split(":")[1]}')
    if not t and f'{iid.split(":")[0]}:block/{iid.split(":")[1]}' in models:
        t = resolve_tex(f'{iid.split(":")[0]}:block/{iid.split(":")[1]}')
    if not t or t not in texfiles: continue
    z, n = texfiles[t]
    try:
        im = Image.open(io.BytesIO(z.read(n))).convert('RGBA')
        w = im.width; im = im.crop((0, 0, w, min(w, im.height))).resize((16, 16), Image.NEAREST)
    except Exception: continue
    b = im.tobytes(); h = hashlib.md5(b).hexdigest()
    if h not in hashidx: hashidx[h] = len(tiles); tiles.append(im)
    icon_of[iid] = hashidx[h]
COLS = 64; rows = (len(tiles) + COLS - 1) // COLS
atlas = Image.new('RGBA', (COLS * 16, rows * 16))
for i, im in enumerate(tiles): atlas.paste(im, ((i % COLS) * 16, (i // COLS) * 16))
atlas.save(os.path.join(OUTDIR, 'atlas.png'), optimize=True)
print('items', len(items), 'icons', len(icon_of), 'tiles', len(tiles))

# ---- compact item table: [id, name, iconIndex]
def pretty(i): return i.split(':')[1].replace('_', ' ').title()
itemlist = [[i, names.get(i) or pretty(i), icon_of.get(i, -1)] for i in order]
mods_used = sorted({i.split(':')[0] for i in items})
json.dump({'mc': '1.20.1', 'packFormat': 15, 'cols': COLS, 'items': itemlist, 'tags': sorted(tags),
           'mods': {m: modnames.get(m, m) for m in mods_used}, 'recipes': kept},
          open(os.path.join(OUTDIR, 'data.json'), 'w'), separators=(',', ':'))
