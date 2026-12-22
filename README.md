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
   installed earlier that are no longer listed. It is all or nothing: if a download or a replacement fails, the old
   files stay, and an update that was interrupted halfway is undone on the next launch. A folder that has to become a
   file is only removed if everything in it belongs to the pack.
5. **Starts the game.** If something failed, it asks whether to start anyway.

## Install

**With the installer:** double-click `packsync.jar`, or run `java -jar packsync.jar`. Enter the pack's address, choose
Minecraft Launcher or Prism Launcher, and press **Install**. If the pack is already installed, the button says
**Update** and your folder, variant and memory are kept.

**By hand:** put `packsync.jar` in the game directory and add the `-javaagent:` line above to the JVM arguments.

| Optional JVM argument | Effect |
|---|---|
| `-Dpacksync.required=true` | Don't start the game if the sync fails or no address is set |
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
| `files[].url` | no | Where to download it. Default: `path`, relative to the manifest, after redirects |
| `clean` | no | List of folders where every `.jar` not in `files` is **deleted**, including mods players added |

Files in the pack are restored on every launch, so leave out `options.txt` and configs that players change.

## Commands

```sh
java -jar packsync.jar generate <folder> --include mods --include config   # write <folder>/manifest.json
java -jar packsync.jar sync <manifest-url> <folder>                        # sync a folder without the game
java -jar packsync.jar hash <file>...                                      # print SHA-256
```

`generate` stops, and keeps the previous manifest, if an included folder doesn't exist, if clients would reject the
manifest, or if there are no files. To publish an empty pack on purpose, which makes clients delete everything they
installed from it, add `--allow-empty`.

## Build

Needs a JDK 17+. On Windows, use `gradlew.bat` instead of `./gradlew`.

```sh
./gradlew build                    # build/libs/packsync.jar
./gradlew build -Ppack=../MyPack   # build/libs/<pack>-installer.jar
```

To preset the installer's pack, name and icon, copy `installer.properties.example` to `MyPack/installer.properties`,
edit it, and build with `-Ppack`.

## Signed and encrypted packs

The pack owner can **seal** the manifest: it is signed (Ed25519), then encrypted together with its signature
(AES-256-GCM). A `packsync.jar` built with the pack's keys only accepts manifests sealed with them.

1. Create the keys, once per pack. Keep the file secret and back it up: without it you can't update the pack for the
   players who have your jar.

   ```sh
   java -jar packsync.jar keygen pack.key
   ```

2. Add the two lines it prints to `installer.properties`, set `server=` to the pack's address, for example
   `https://example.com/modpacks/friends`, remove `offline=` if it is set, and build. Give players this jar.
3. Write the manifest. The installer also needs `name`, `minecraft` and `loader` in it:

   ```sh
   java -jar packsync.jar generate <folder> --name friends --minecraft 1.20.1 --loader "forge 47.4.28"
   ```

4. Seal it, and upload `manifest.sealed` so that the pack's address returns it. Do not upload `manifest.json`.

   ```sh
   java -jar packsync.jar seal <folder>/manifest.json --key pack.key --base-url https://example.com/modpacks/friends/files/
   ```

   To also encrypt the mods you host yourself, add `--encrypt-to <empty folder>` and upload that folder's content to
   `--base-url` instead of the mods. Mods that the manifest links to elsewhere, such as Modrinth, stay as they are.

Repeat steps 3 and 4 for every update. The jar only changes if the keys do.

## Security

Mods have full access to the player's PC, and whoever controls the manifest chooses the mods. The hashes prove that a
file matches the manifest, **not that the manifest is genuine**. Always use `https://`, and only install packs from
people you trust.

With a sealed manifest:

- The **signature** proves that the pack's owner wrote it. Someone who takes over the server can't add or change mods,
  or go back to a manifest older than the one a player last installed.
- The **encryption** hides the list of mods from people without the jar. The key is inside the jar, so anyone who has
  the jar can read the list and decrypt the mods. Mods sealed without `--encrypt-to` are not encrypted.
- Players must get the jar from a place they trust, because the keys are in it.

## Licenses

`src/main/java/com/cl3t4p/packsync/json/` is the JSON reader of [Gson](https://github.com/google/gson), under the Apache License 2.0.
