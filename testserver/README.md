# packsync test server

A single-file Python server (3.9+, no dependencies) that implements [`../docs/server.md`](../docs/server.md).

> [!IMPORTANT]
> **It speaks plain HTTP, so it needs HTTPS in front of it before anyone uses it over the internet.** packsync installs
> whatever the manifest says, and mods run with full access to players' PCs. Over plain HTTP, anyone on the network
> path could swap the manifest and push malware. Use `http://` only on `127.0.0.1` or your own LAN for testing.
> For real use, run it behind Caddy (automatic Let's Encrypt certificates) and publish with an `https://` URL.
> See [Server & Security docs](../docs/server.md). Note: this Python server is unsigned dev-only; use `packsync-srv` for signed production packs.
>
> ```
> packs.example.com {
>     reverse_proxy 127.0.0.1:8080
> }
> ```
> ```sh
> python3 packsync_server.py serve --host 127.0.0.1 --port 8080
> python3 packsync_server.py publish packs-src/* --public-url https://packs.example.com
> ```

## Quick start

```sh
cd testserver
python3 packsync_server.py example packs-src            # sample pack with fake Fabric mods (full / lite / potato)
python3 packsync_server.py publish packs-src/* --public-url http://127.0.0.1:8080
python3 packsync_server.py serve --port 8080
```
On Windows use `py` instead of `python3`.

Open http://127.0.0.1:8080/ to see every pack and variant with its ready-to-copy JVM argument. Test without
Minecraft:

```sh
java -jar ../packsync.jar sync http://127.0.0.1:8080/packs/survival-1.21.1/lite/manifest.json ./test-game
```

## Your own pack

```
packs-src/
└── survival-1.21.1/
    ├── pack.json
    ├── mods/*.jar
    ├── config/...
    └── variants/lite/config/...      (files that replace or add to the full ones in lite)
```

```json
{
  "name": "survival-1.21.1",
  "minecraft": "1.21.1",
  "loader": "fabric 0.16.10",
  "include": ["mods", "config"],
  "clean": ["mods"],
  "variants": {
    "full": {},
    "lite":   { "exclude": ["mods/iris-*.jar", "mods/distanthorizons-*.jar"], "overlay": "variants/lite" },
    "potato": { "extends": "lite", "exclude": ["mods/entity_model_features-*.jar"] }
  }
}
```

Change files, run `publish` again, and players get the changes on their next launch. `publish` prints what changed
and warns you when:
- a variant leaves out a mod that is **not client-only**, so those players can't join the server,
- a remaining mod **depends** on one that was left out, so the game would crash,
- an `exclude` pattern **matches nothing**, which is probably a typo.

## Downloading from Modrinth or another CDN

By default players download every file from this server. Two optional keys in `pack.json` change that:

```json
{
  "modrinth": true,
  "urls": { "mods/some-mod-1.0.jar": "https://cdn.example.com/some-mod-1.0.jar" }
}
```

- `modrinth`: `publish` sends the SHA-512 hashes of the pack's `.jar` and `.zip` files to the Modrinth API. Files
  that Modrinth hosts with exactly the same bytes get their `cdn.modrinth.com` link. The others, and all files if the
  lookup fails, are served from here as before.
- `urls`: your own links, by path in the pack. They win over `modrinth`. They must be `https://`. `publish`
  downloads each one and stops if it isn't the same file as the one in the pack folder.

The link doesn't need to contain a hash: the SHA-256 is in the manifest and the client checks it after downloading.
Keep the files in the pack folder, because `publish` reads their hashes from there. They aren't copied to `blobs/`.

## Modrinth App instances (.mrpack)

`publish` also writes `packs/<name>/<variant>/pack.mrpack` for every variant. It's served with a download link on the
home page. Importing it in the Modrinth App creates an instance with the right Minecraft version and loader, and with
`packsync.jar` plus a `PACKSYNC-README.txt` in the instance folder. The player then adds the `-javaagent:` line to the
instance's Java arguments once. The mods themselves are not in the `.mrpack`, because packsync downloads them.

This needs `"minecraft"` and `"loader"` in `pack.json` (`"fabric 0.16.10"`, `"quilt …"`, `"forge …"`,
`"neoforge …"` or `"vanilla"`), and `packsync.jar` built at `../packsync.jar` (or pass `--client-jar`). Otherwise
`publish` skips the `.mrpack` with a warning.

## Prism Launcher instances (.zip)

`publish` also writes `packs/<name>/<variant>/prism.zip` (same requirements as the `.mrpack`). It is a Prism instance
export containing `instance.cfg` (with `-javaagent:packsync.jar=<manifest url>` already set as the instance's Java
arguments), `mmc-pack.json` (Minecraft + loader), and `minecraft/packsync.jar`. Players import it
(**Add Instance → Import**) and press Play, with no manual setup.

## Players on other PCs

`--public-url` is baked into the manifests, so it must be an address your friends can reach: your HTTPS domain
(`https://packs.example.com`), or `http://192.168.1.50:8080` for a LAN test only. Re-run `publish` after changing it.
`serve` listens on all interfaces (`0.0.0.0`) by default. Behind Caddy, use `--host 127.0.0.1` so the plain-HTTP
port can't be reached from outside.

Sealed packs: put `manifest.sealed` in `data/modpacks/<pack>/` and the files it doesn't link elsewhere in
`data/modpacks/<pack>/files/`. They are served at `/modpacks/<pack>` and `/modpacks/<pack>/files/<path>`.

Layout of `data/`: `blobs/<sha256>` (every file, stored once), `packs/<name>/<variant>/manifest.json`, `packs/index.json`.
