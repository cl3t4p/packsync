# Complete End-to-End Setup & Migration Guide

This walkthrough covers standing up a hardened, multi-maintainer **packsync 2.2+** production deployment from scratch—and also notes the exact steps to seamlessly migrate an existing pre-self-update deployment without breaking players or rotating existing operational keys.

All commands use realistic example values:
- **Public pack server:** `https://packs.example.com` (backend host `10.0.0.14:8089`)
- **Reverse-proxy ingress peers:** `10.0.0.4`, `10.0.0.5`
- **Authentik OIDC issuer:** `https://auth.example.com/application/o/packsync/`
- **Authentik group:** `packsync-maintainers`
- **Maintainers (3 total, 2-of-3 quorum):** `alice`, `bob`, `carol`
- **Example Authentik immutable `sub` IDs:**
  - `alice`: `aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111`
  - `bob`:   `bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222`
  - `carol`: `cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333`

> **No chicken-and-egg problem:** Every `keygen`, `root init`, `keyset propose --origin ...`, `client propose --origin ...`, and `cosign` command in Step 2 and Step 3 runs **100% offline**—`--origin` only embeds metadata and makes zero network requests. You generate `packsync-root.json` offline *before* starting or upgrading the production server.

---

## Step 1 — Configure Authentik OIDC

1. **Create the maintainer group:**
   - **Directory → Groups → Create** → Name: `packsync-maintainers`
   - Add `alice`, `bob`, and `carol`.
2. **Create the OAuth2/OpenID Provider (`packsync-oidc`):**
   - **Applications → Providers → Create → OAuth2/OpenID Provider**
   - **Client type:** `Confidential` (PKCE S256 is always enforced by `packsync-srv`)
   - **Client ID:** e.g. `packsync-oidc-9bccd8a5743aa81b`
   - **Client Secret:** save securely (used in Step 4 as a `0400` mounted secret file)
   - **Redirect URIs (Strict):** `https://packs.example.com/auth/callback`
   - **Post-logout Redirect URI:** `https://packs.example.com`
   - **Subject mode:** `Based on the User's hashed ID` (`hashed_user_id`, immutable)
   - **Include claims in id_token:** enabled
   - **Signing Key:** select an RS256/ES256 signing certificate
   - **Scopes:** `openid`, `email`, `profile` (Authentik's default `profile` scope includes `groups`; attach a `groups` scope if customized)
3. **Create the Application (`packsync`):**
   - **Applications → Applications → Create** → Launch URL: `https://packs.example.com/admin`, bind to `packsync-oidc` and optionally bind a group policy for `packsync-maintainers`.
4. **Record each maintainer's immutable `sub`:**
   - Obtain each maintainer's `sub` from Authentik (or from the `auth-login` entry in `data/publish.log` once logged in). Because `/client/keys.json` is public, always bind keys using opaque `sub:<authentik_sub>` rather than usernames.

---

## Step 2 — Offline 2-of-3 Cold Root & Operational Key Ceremony

Build `packsync-srv` locally once (JDK 17+ and Rust stable):

```sh
cd server && cargo build --release && cd ..
install -m 0755 server/target/release/packsync-srv ~/.local/bin/packsync-srv
```

### 2.1 Generate Cold Root & Daily Operational Keypairs (Offline)

Each of the 3 maintainers creates an offline **cold Root key** (kept in a password manager / encrypted USB and rarely touched) and a daily **operational key**:

```sh
mkdir -p ~/keys && chmod 0700 ~/keys

# Example (Alice):
packsync-srv keygen --out ~/keys/alice-root.key --pub-out alice-root.pub.json --label "alice-root"
packsync-srv keygen --out ~/keys/alice-op.key   --pub-out alice-op.pub.json   --label "alice-op"
```

- `bob` and `carol` run the same commands for `bob-root`/`bob-op` and `carol-root`/`carol-op`.
- **Migrating from pre-self-update packsync?** Maintainers **keep their existing operational `.key` files**! Only generate new cold `*-root.key` pairs, and extract the 3 existing public keys from your legacy `packsync-keys.json` into `alice-op.pub.json`, `bob-op.pub.json`, and `carol-op.pub.json` (each as a single `PublicKeyEntry` object or `packsync-keys-v1` bundle). This keeps all existing signed manifests valid and allows legacy `packsync.jar` players to upgrade with zero clicks.
- Share **only** the `*.pub.json` files among maintainers and verify each `key_id` out-of-band. Never upload or share `*.key` files.

### 2.2 Assemble & 2-of-3 Co-Sign Root v1 (`packsync-root.json`)

```sh
# Alice assembles Root v1 (1 of 2 signatures):
packsync-srv root init \
  --origin https://packs.example.com \
  --threshold 2 \
  --pub-key bob-root.pub.json \
  --pub-key carol-root.pub.json \
  --key ~/keys/alice-root.key \
  -o root-v1.psproposal

# Alice sends root-v1.psproposal to Bob.
# Bob reviews, adds signature 2 of 2, and exports the pinned trust anchor packsync-root.json:
packsync-srv cosign root-v1.psproposal \
  --key ~/keys/bob-root.key \
  --raw-out packsync-root.json
```

`packsync-root.json` and `root-v1.psproposal` contain **only public keys and signatures**. Share both with all maintainers.

### 2.3 Assemble & 2-of-3 Co-Sign Operational Keyset Rev 1 (`keys-rev1.psproposal`)

Because `--principal` applies to one `--add` key per invocation, chain the 3 maintainers locally into a single **revision 1** keyset with roles `client,pack,index`, thresholds `client=2, pack=1, index=1`, 180-day expiry, and immutable `sub:` bindings:

```sh
# 1. Seed with Alice's operational key & Authentik sub
packsync-srv keyset propose \
  --origin https://packs.example.com \
  --add alice-op.pub.json \
  --principal sub:aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111aaaa1111 \
  --roles client,pack,index \
  --client-threshold 1 --pack-threshold 1 --index-threshold 1 \
  --revision 1 --expires-days 180 \
  --key ~/keys/alice-root.key \
  -o /tmp/k1.psproposal
jq '.envelope' /tmp/k1.psproposal > /tmp/k1.env.json

# 2. Add Bob's operational key & raise client threshold to 2
packsync-srv keyset propose \
  --current-keys /tmp/k1.env.json \
  --add bob-op.pub.json \
  --principal sub:bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222bbbb2222 \
  --roles client,pack,index \
  --client-threshold 2 --pack-threshold 1 --index-threshold 1 \
  --revision 1 --expires-days 180 \
  --key ~/keys/alice-root.key \
  -o /tmp/k2.psproposal
jq '.envelope' /tmp/k2.psproposal > /tmp/k2.env.json

# 3. Add Carol's operational key -> final keys-rev1.psproposal (1 of 2 Root signatures)
packsync-srv keyset propose \
  --current-keys /tmp/k2.env.json \
  --add carol-op.pub.json \
  --principal sub:cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333cccc3333 \
  --roles client,pack,index \
  --client-threshold 2 --pack-threshold 1 --index-threshold 1 \
  --revision 1 --expires-days 180 \
  --key ~/keys/alice-root.key \
  -o keys-rev1.psproposal
rm -f /tmp/k1.psproposal /tmp/k1.env.json /tmp/k2.psproposal /tmp/k2.env.json

# Bob reviews the diff and co-signs (2 of 2 Root signatures):
packsync-srv cosign keys-rev1.psproposal --key ~/keys/bob-root.key
```

---

## Step 3 — Build Production Java Artifacts & Co-Sign `packsync-core.jar`

### 3.1 Build `packsync.jar`, `packsync-core.jar`, and `packsync-migrator.jar`

Using the 2-of-3 signed `packsync-root.json` from Step 2.2:

```sh
./build.sh --root ./packsync-root.json
```

Verify that `/packsync-root.json` is baked into `packsync.jar` and that `packsync-migrator.jar` pins the exact SHA-256 of `packsync.jar`:

```sh
unzip -l packsync.jar | grep packsync-root.json
sha256sum packsync.jar
unzip -p build/libs/packsync-migrator.jar packsync-next.sha256
```

### 3.2 Propose & 2-of-3 Co-Sign Initial Client Release (`client-rev1.psproposal`)

Client core releases are signed by **2-of-3 `client` operational keys** (not cold Root keys):

```sh
# Alice proposes rev 1 (offline using --origin):
packsync-srv client propose ./packsync-core.jar \
  --version 2.2.0 \
  --min-java 17 \
  --expires-days 180 \
  --origin https://packs.example.com \
  --revision 1 \
  --notes "Initial self-updating core release" \
  --key ~/keys/alice-op.key \
  -o client-rev1.psproposal

# Bob reviews SHA-256/version/origin and co-signs with his operational key:
packsync-srv cosign client-rev1.psproposal --key ~/keys/bob-op.key
```

---

## Step 4 — Deploy Hardened Server, Secrets, Firewall & Reverse Proxy

### 4.1 Prepare Host Directories & File-Based Secrets

On the application host (example: `10.0.0.14`, Rocky Linux with SELinux enforcing):

```sh
mkdir -p /srv/packsync/data /srv/packsync/server/deploy/secrets
chmod 0700 /srv/packsync/data /srv/packsync/server/deploy/secrets

# Copy the pinned Root v1 trust anchor (public-only):
install -m 0644 ./packsync-root.json /srv/packsync/packsync-root.json

# Store OIDC client secret & session secret in 0400 files (keeps them out of `docker inspect`):
printf '%s' 'YOUR_AUTHENTIK_CLIENT_SECRET' > /srv/packsync/server/deploy/secrets/oidc_client_secret
openssl rand -hex 32 | tr -d '\n'          > /srv/packsync/server/deploy/secrets/session_secret
chmod 0400 /srv/packsync/server/deploy/secrets/*
sudo chown -R 65532:65532 /srv/packsync/data /srv/packsync/server/deploy/secrets
```

Create `/srv/packsync/server/deploy/.env` (`chmod 0600`):

```dotenv
OIDC_CLIENT_ID=packsync-oidc-9bccd8a5743aa81b
OIDC_CLIENT_SECRET_FILE=/run/secrets/oidc_client_secret
SESSION_SECRET_FILE=/run/secrets/session_secret
OIDC_REQUIRED_GROUP=packsync-maintainers
```

Uncomment the two `/run/secrets/*:ro,Z` mounts in `server/deploy/docker-compose.yml`, confirm `PACKSYNC_ROOT_KEYS=/config/packsync-root.json` and `PACKSYNC_TRUSTED_PROXIES="127.0.0.1/32,::1/128,10.0.0.4/32,10.0.0.5/32"` (never include broad `172.16.0.0/12` on multi-tenant Docker hosts), and start the container:

```sh
docker compose -f /srv/packsync/server/deploy/docker-compose.yml up -d --build
docker ps --filter name=packsync
```

### 4.2 Restrict Backend Port at the Docker Firewall Layer (`DOCKER-USER`)

Because Docker publishes `10.0.0.14:8089:8080` via `PREROUTING` DNAT + `FORWARD`, **`firewalld` `INPUT` rich rules are bypassed**. Filter in `DOCKER-USER` (permitting strictly `10.0.0.4/32` and `10.0.0.5/32` to the container's published port `8080` and dropping all other external sources). Keeping direct `10.0.0.14:8089:8080` + `DOCKER-USER` preserves the real ingress peer IPs (`10.0.0.4` / `10.0.0.5`) expected by `PACKSYNC_TRUSTED_PROXIES`.

> If you instead bind `127.0.0.1:8089:8080` behind a host `systemd-socket-proxyd` relay, pin a dedicated Compose bridge subnet (e.g. `172.30.89.0/29`) and add strictly that single gateway IP (`172.30.89.1/32`) to `PACKSYNC_TRUSTED_PROXIES`.

### 4.3 Configure Reverse Proxy (Nginx / Caddy)

Install `server/deploy/nginx.conf` (or `server/deploy/Caddyfile`) on your ingress peer(s), verifying these critical routes are present:
- Public GET/HEAD text regex includes `/client/root/[1-9][0-9]*\.json|/client/keys\.json|/client/release\.json`
- `location ~ "^/api/admin/client/proposal/(preview|apply)$"` with tight `client_max_body_size 96M;`
- `location = /api/admin/download/packsync-srv` (`GET`/`HEAD`, `gzip off; proxy_buffering off;`)
- `location = /api/admin/events` (SSE, `gzip off; proxy_buffering off; proxy_cache off; proxy_read_timeout 3600s;`)
- `/healthz` is **not** exposed publicly (falls through to `404`).

Validate and reload (`nginx -t && systemctl reload nginx`).

### 4.4 Install Daily GC & Cryptographic Verification Timer

```sh
sudo install -m 0644 server/deploy/packsync-gc.service /etc/systemd/system/packsync-gc.service
sudo install -m 0644 server/deploy/packsync-gc.timer   /etc/systemd/system/packsync-gc.timer
sudo systemctl daemon-reload
sudo systemctl enable --now packsync-gc.timer
```

---

## Step 5 — Commit TUF-lite Trust Chain & Verify Live Server

1. Open `https://packs.example.com/admin` and sign in via Authentik OIDC.
2. Confirm the top bar shows the green **`Live`** SSE indicator.
3. Open **Client & Keys** and drag-and-drop, review, and commit the three proposals in order:
   1. `root-v1.psproposal` → publishes `/client/root/1.json`
   2. `keys-rev1.psproposal` → publishes `/client/keys.json` (activates dynamic keys & signed `sub:` principal bindings in memory immediately)
   3. `client-rev1.psproposal` → stores `packsync-core.jar` in `/files/<sha256>` and publishes `/client/release.json`
4. Confirm the top bar now displays your **Bound Key** pill (`Bound key: <your_key_id>…`).
5. Open **Storage & Audit** → click **Verify All Blobs & Signatures** → confirm **`VERIFY OK`**.
6. Smoke-test public & protected endpoints:
   ```sh
   curl -fsS https://packs.example.com/client/root/1.json   | head -c 120 && echo
   curl -fsS https://packs.example.com/client/keys.json     | head -c 120 && echo
   curl -fsS https://packs.example.com/client/release.json  | head -c 120 && echo
   curl -s -o /dev/null -w '%{http_code}\n' https://packs.example.com/healthz                      # expect 404
   curl -s -o /dev/null -w '%{http_code}\n' https://packs.example.com/api/admin/download/packsync-srv # expect 401
   ```
7. *(If migrating from a legacy deployment)* Remove `PACKSYNC_KEY_BINDINGS` from `.env` and delete legacy `packsync-keys.json` from the host once verified.

---

## Step 6 — Onboard / Migrate Maintainers

Each maintainer (`alice`, `bob`, `carol`) performs this one-time workstation setup:

1. **Install the matching `packsync-srv` CLI:**
   - **Linux x86_64:** Log into `https://packs.example.com/admin`, click **Download packsync-srv (Linux x86_64)**, and run:
     ```sh
     install -m 0755 ~/Downloads/packsync-srv ~/.local/bin/packsync-srv
     ```
   - **macOS / Windows:** Build `server/` from source (`cargo build --release`).
2. **Initialize the local verified trust cache once** (eliminates `--root-keys` / `--pub` flags on all future commands):
   ```sh
   packsync-srv trust init \
     --server https://packs.example.com \
     --root-keys ./packsync-root.json
   packsync-srv trust status
   ```
3. **Publish packs day-to-day:**
   - **Via Pack Builder (`.psunsigned` → `.psbundle`):** Edit in `/admin → Pack Builder`, export `.psunsigned`, sign locally with `packsync-srv sign my-pack-r1.psunsigned --server https://packs.example.com --client-jar ./packsync.jar --key ~/keys/alice-op.key -o release.psbundle`, and upload in `/admin → Publish Release`.
   - **Via CLI Push:** Mint a short-lived `pack-publish` token in `/admin → CLI Push Tokens`, then run:
     ```sh
     export PACKSYNC_PUSH_TOKEN="pst_..."
     packsync-srv push ./packs-src/my-pack \
       --server https://packs.example.com \
       --key ~/keys/alice-op.key \
       --token-env PACKSYNC_PUSH_TOKEN
     ```

---

## Step 7 — 0-Click Migration for Existing Forge 1.20.1 Players (Optional)

If existing players already run a pre-self-update `packsync.jar` on a Forge 1.20.1 pack (with the grandfathered operational keys from Step 2.1):

1. **Canary test first** on a cloned Prism Launcher instance on both Linux and Windows (with Windows Defender active).
2. In `/admin → Pack Builder`, import your live pack into a draft and upload two files:
   - `packsync-next.jar` ← the finalized `packsync.jar` from Step 3.1
   - `mods/packsync-migrator.jar` ← `build/libs/packsync-migrator.jar` from Step 3.1
3. Export `.psunsigned` and sign with **`--client-jar ./packsync.jar`** so `/packsync-installer.jar`, `pack.mrpack`, and `prism.zip` are upgraded to the new bootstrapper simultaneously:
   ```sh
   packsync-srv sign my-pack-r11.psunsigned \
     --server https://packs.example.com \
     --client-jar ./packsync.jar \
     --key ~/keys/alice-op.key \
     -o my-pack-r11.psbundle
   ```
4. Upload and commit `my-pack-r11.psbundle` via `/admin → Publish Release`. *(Do not set `min_client_revision` or `min_keys_revision` yet during the migration window.)*
5. Players launch twice with **zero clicks** and unchanged `JvmArgs`:
   - **Launch #1:** Legacy `packsync.jar` downloads `packsync-next.jar` + `mods/packsync-migrator.jar`; Forge atomically replaces `packsync.jar` (immediately on Linux/macOS, or via detached `javaw.exe` `ReplaceHelper` on Windows exit).
   - **Launch #2:** New immutable `packsync.jar` boots, verifies `/client/root/1.json`, `/client/keys.json`, and `/client/release.json`, and runs `packsync-core.jar`.
6. Once reverse-proxy access logs confirm active players are hitting `GET /client/release.json`, publish a follow-up revision removing `packsync-next.jar` and `mods/packsync-migrator.jar` (packsync deletes both from players' game folders automatically). You may then optionally set `min_keys_revision: 1` and `min_client_revision: 1` in `pack.json`.

---

## Step 8 — Ongoing Maintenance Cheat Sheet

- **Renew `/client/keys.json` every ~5–6 months** (before the `< 30d` warning in `/admin`):
  ```sh
  packsync-srv keyset propose --server https://packs.example.com --expires-days 180 \
    --key ~/keys/alice-root.key -o keys-renew.psproposal
  packsync-srv cosign keys-renew.psproposal --server https://packs.example.com \
    --key ~/keys/bob-root.key --push --token-env PACKSYNC_PUSH_TOKEN   # trust-admin token
  ```
- **Ship a `packsync-core.jar` self-update (2-of-3 `client` operational keys):**
  ```sh
  ./build.sh --root ./packsync-root.json
  packsync-srv client propose ./packsync-core.jar --version 2.2.1 --min-java 17 --expires-days 180 \
    --server https://packs.example.com --notes "Security patch" \
    --key ~/keys/alice-op.key -o client-next.psproposal
  packsync-srv cosign client-next.psproposal --server https://packs.example.com \
    --key ~/keys/bob-op.key --push --token-env PACKSYNC_PUSH_TOKEN     # client-release token
  ```
- **Emergency operational key revocation:**
  1. Revoke the maintainer's Authentik group membership and run `packsync-srv sessions revoke --sub <sub_id> --with-tokens --data /data`.
  2. Revoke their key via 2-of-3 Root-signed `keyset propose --server ... --revoke <key_id>` + `cosign --push`.
  3. Bump `min_keys_revision` to the new keyset revision on active packs so offline/MITM'd clients immediately fail closed if an attacker withholds `/client/keys.json`.
