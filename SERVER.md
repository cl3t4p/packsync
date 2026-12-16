# packsync server

What a server must provide for the packsync client. [`testserver/`](testserver/README.md) implements all of it.
`src/packsync/Sync.java` is the reference for what the client accepts.

## 1. HTTP

| URL | Content | `Cache-Control` |
|---|---|---|
| `/packs/<pack>/<variant>/manifest.json` | Manifest (section 2) | `no-cache` |
| `/packs/index.json` | List of packs, used by the installer (section 5) | `no-cache` |
| `/files/<sha256>` | The file with that hash | `public, max-age=31536000, immutable` |

- Use **HTTPS**. Plain `http://` is only for testing on your own PC or LAN.
- Answer with status `200`. The client treats any other final status as a failure and never sends `Range`.
- Redirects are followed, except from https to http.
- Files must be readable without a login.
- Return `404` unless the hash matches `^[0-9a-f]{64}$`, and check it before touching the filesystem.

The client downloads up to 4 files at once and tries each one 3 times.

## 2. Manifest

```json
{
  "generated": "2026-12-14T10:00:00Z",
  "files": [
    {
      "path": "mods/sodium-fabric-0.6.5+mc1.21.1.jar",
      "sha256": "<64 hex characters>",
      "size": 1048576,
      "url": "https://packs.example.com/files/<sha256>"
    }
  ],
  "clean": ["mods"]
}
```

| Key | Required | Meaning |
|---|---|---|
| `files` | yes | List of files. It can't be empty if `clean` is set |
| `files[].path` | yes | Where the file goes in the game directory, including its filename |
| `files[].sha256` | yes | SHA-256 of the file |
| `files[].url` | no | `http(s)` link, absolute or relative to the manifest, on any host. Default: `path`, relative to the manifest |
| `files[].size` | no | Size in bytes, informational |
| `clean` | no | List of folders where every `.jar` not in `files` is deleted |
| `generated` | no | Timestamp, informational |

Unknown keys are ignored with a warning. Any other mistake makes the client reject the whole manifest.

**Path rules**

- Relative, with `/` as separator. No `\`, no `:`, and no empty, `.` or `..` segments.
- Not inside `.packsync`.
- Unique, ignoring case.
- Valid on Windows: no `<>"|?*`, no segment ending in a dot or space, no reserved names such as `CON` or `NUL`. The
  client doesn't check this rule, so the server must.

## 3. Storage

```
data/
├── blobs/<sha256>                           every file, stored once
├── packs/index.json
├── packs/<pack>/<variant>/manifest.json
└── tmp/                                     unfinished writes
```

- Never change a blob. Write it to `tmp/`, hash it, then rename it into `blobs/`.
- Store every blob before publishing a manifest that uses it.
- Replace manifests atomically: write a temporary file, then rename it.
- Delete a blob only after no manifest has used it for a while, so running downloads don't break.

## 4. Packs and variants

Each pack is a folder with a `pack.json`. A variant is a version of the pack with its own manifest, for example one
without heavy mods for weaker PCs.

```json
{
  "name": "survival-1.21.1",
  "minecraft": "1.21.1",
  "loader": "fabric 0.16.10",
  "include": ["mods", "config"],
  "clean": ["mods"],
  "variants": {
    "full": {},
    "lite": { "exclude": ["mods/iris-*.jar", "shaderpacks/**"], "overlay": "variants/lite" },
    "potato": { "extends": "lite", "exclude": ["mods/entity_model_features-*.jar"] }
  }
}
```

| Key | Meaning |
|---|---|
| `name` | Must match `^[a-z0-9][a-z0-9._-]*$` |
| `minecraft`, `loader` | Versions the installer sets up. `minecraft` is required for the installer |
| `include` | Folders to publish. Default: `["mods"]` |
| `clean` | Copied to the manifest |
| `variants` | Names must match `^[a-z0-9][a-z0-9_-]*$`. Default: a single `full` variant |
| `modrinth` | `true` to link to Modrinth for files it hosts with the same bytes |
| `urls` | `{ "<path>": "https://..." }`, explicit download links. They win over `modrinth` |

**Variant keys**

- `exclude`: patterns matched against the whole path, ignoring case. `*` stays within a folder, `**` crosses folders.
- `overlay`: a folder whose files are added to the variant, or replace the ones with the same path.
- `extends`: start from another variant. Excludes and overlays add up; cycles are an error.
- `include`, `clean`: override the pack's value.

Files are collected from `include`, then excludes are removed, then overlays are applied.

**When publishing**

- Stop before writing any manifest if a path breaks the rules in section 2, or a file behind `urls` has another hash.
- Warn if an exclude matches nothing, a variant lacks a dependency, or it leaves out a mod that isn't client-only.
- Delete the manifests of removed variants, so their URLs return `404`.

## 5. Pack index

```json
{
  "packs": [
    {
      "name": "survival-1.21.1",
      "minecraft": "1.21.1",
      "loader": "fabric 0.16.10",
      "variants": {
        "full": {
          "url": "https://packs.example.com/packs/survival-1.21.1/full/manifest.json",
          "files": 84,
          "bytes": 412000000
        }
      }
    }
  ]
}
```

`files` and `bytes` are only shown to the player.

## 6. Testing

```sh
java -jar packsync.jar sync https://packs.example.com/packs/<pack>/<variant>/manifest.json ./test
```

- The first run ends with `0 failed`, and a second run with `0 downloaded`.
- After you replace or remove a mod and publish again, the next run does the same in `./test`.
- With `"clean": ["mods"]`, an extra jar in `./test/mods` is deleted.
- After you corrupt a blob, a sync into an empty folder reports `SHA-256 mismatch` and installs nothing.
- `/files/ABC` and unknown hashes return `404`.
