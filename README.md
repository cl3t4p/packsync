# packsync

Keeps a Minecraft modpack up to date for everyone who plays it. On every launch, before the game loads, packsync
downloads the mods that are missing or changed and removes the ones that left the pack.

- Vanilla, Fabric, Quilt, Forge and NeoForge, Minecraft 1.18+
- Linux and Windows, Java 17+
- One jar, no dependencies

## How it works

packsync is a Java agent: one JVM argument makes it run before the game.

```
-javaagent:packsync.jar=https://example.com/pack/manifest.json
```

On every launch it:

1. **Downloads the manifest**, the list of the pack's files and their SHA-256 hashes. If it is malformed, nothing is
   changed.
2. **Checks the local files** against it.
3. **Downloads what is missing or different** to `.packsync/downloads/` and verifies each hash there.
4. **Applies the update** once every download is verified: it replaces the game's files and deletes the ones it
   installed earlier that are no longer listed. If a download fails, the old files stay.
5. **Starts the game.** If something failed, it asks whether to start anyway.

## Install

**With the installer:** double-click `packsync.jar`, or run `java -jar packsync.jar`. Enter the pack's address, choose
Minecraft Launcher or Prism Launcher, and press **Install**. If the pack is already installed, the button says
**Update** and your folder, variant and memory are kept.

**By hand:** put `packsync.jar` in the game directory and add the `-javaagent:` line above to the JVM arguments.

| Optional JVM argument | Effect |
|---|---|
| `-Dpacksync.required=true` | Don't start the game if the sync fails |
| `-Dpacksync.ui=false` | No progress window |
| `-Dpacksync.gameDir=<dir>` | Override the detected game directory |

The log is in `.packsync/packsync.log` inside the game directory.

## Manifest

```json
{
  "files": [
    {
      "path": "mods/sodium.jar",
      "sha256": "<64 hex characters>",
      "url": "https://example.com/files/sodium.jar"
    }
  ],
  "clean": ["mods"]
}
```

| Key | Required | Meaning |
|---|---|---|
| `files[].path` | yes | Where the file goes, inside the game directory |
| `files[].sha256` | yes | SHA-256 of the file |
| `files[].url` | no | Where to download it. Default: `path`, relative to the manifest |
| `clean` | no | List of folders where every `.jar` not in `files` is **deleted**, including mods players added |

Files in the pack are restored on every launch, so leave out `options.txt` and configs that players change.

## Commands

```sh
java -jar packsync.jar generate <folder> --include mods --include config   # write <folder>/manifest.json
java -jar packsync.jar sync <manifest-url> <folder>                        # sync a folder without the game
java -jar packsync.jar hash <file>...                                      # print SHA-256
```

## Build

Needs a JDK 17+. Run `./build.sh` on Linux or `build.bat` on Windows to create `packsync.jar`.

To preset the installer's pack, name and icon, copy `installer.properties.example` to `installer.properties` and edit
it before building.

## Security

Mods have full access to the player's PC, and whoever controls the manifest chooses the mods. The hashes prove that a
file matches the manifest, **not that the manifest is genuine**. Always use `https://`, and only install packs from
people you trust.

## TODO

- [ ] **Signed manifests** (not implemented): the pack owner signs the manifest, and packsync rejects it unless the
  signature matches a public key the player already has.
