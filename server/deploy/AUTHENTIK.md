# Authentik OIDC Setup for packsync

1. **Create a new permission group in Authentik:**
   - **Directory → Groups → Create**: e.g. `packsync-maintainers`.
   - Add yourself and your trusted pack-maintainer friends to this group.

2. **Create an OAuth2/OpenID Provider in Authentik (`https://auth.nocturn9x.space`):**
   - **Applications → Providers → Create → OAuth2/OpenID Provider**
   - **Name:** `packsync`
   - **Client type:** `Confidential` (recommended) or `Public` (PKCE S256 is always used)
   - **Redirect URIs (Strict):** `https://packs.nocturn9x.space/auth/callback`
   - **Signing Key:** Select your RS256/ES256 Authentik signing certificate
   - **Scopes:** ensure `openid`, `email`, `profile`, and `groups` (Authentik's default `goauthentik.io/providers/oauth2/scope-profile` or a custom `groups` property mapping returning `request.user.ak_groups`) are included.

3. **Create the Application in Authentik:**
   - **Applications → Applications → Create**
   - **Name:** `packsync`, **Slug:** `packsync`, **Provider:** `packsync`
   - **Launch URL:** `https://packs.nocturn9x.space/admin`
   - Optionally bind a Policy/Group Binding to `packsync-maintainers` at the Authentik application level as defense-in-depth (the server ALSO enforces `OIDC_REQUIRED_GROUP=packsync-maintainers` on every session and CLI token).

4. **Configure `packsync-srv` environment variables:**
   ```env
   PUBLIC_BASE_URL=https://packs.nocturn9x.space
   # Mandatory pinned 2-of-3 cold Root v1 trust anchor (container refuses startup if missing/invalid)
   PACKSYNC_ROOT_KEYS=/config/packsync-root.json
   OIDC_ISSUER_URL=https://auth.nocturn9x.space/application/o/packsync/
   OIDC_CLIENT_ID=<from Authentik>
   OIDC_CLIENT_SECRET=<from Authentik>
   OIDC_REQUIRED_GROUP=packsync-maintainers
   OIDC_GROUPS_CLAIM=groups
   SESSION_SECRET=<openssl rand -hex 32>
   # Preferred: bind opaque immutable Authentik `sub:` principals directly inside signed `/client/keys.json` (`--principal sub:<authentik_sub>`; avoid `user:` since `/client/keys.json` is public).
   # Legacy fallback only before `/client/keys.json` defines `principals`:
   # PACKSYNC_PUB_KEYS=/config/packsync-keys.json
   # PACKSYNC_KEY_BINDINGS=sub:<your_authentik_sub>=<your_key_id>,sub:<friend1_sub>=<friend1_key_id>
   ```

5. **Multi-maintainer workflow (zero private keys on the server, TUF-lite dynamic keys):**
   - Each maintainer generates an offline cold Root keypair and a daily operational keypair locally:
     ```sh
     packsync-srv keygen --out ~/keys/friend1-root.key --pub-out friend1-root.pub.json --label "friend1-root"
     packsync-srv keygen --out ~/keys/friend1-op.key   --pub-out friend1-op.pub.json   --label "friend1-op"
     ```
   - Initialize and 2-of-3 co-sign Root v1 (`packsync-srv root init ... -o root-v1.psproposal` + `packsync-srv cosign root-v1.psproposal --key <m2-root.key> --raw-out packsync-root.json`), mount `packsync-root.json` read-only at `/config/packsync-root.json`, bake it into `packsync.jar` via `./build.sh --root packsync-root.json`, and commit `root-v1.psproposal` in `/admin` → **Client & Keys**.
   - Authorize each maintainer's operational key and Authentik `sub:` inside signed `/client/keys.json` using `packsync-srv keyset propose --add friend1-op.pub.json --principal sub:<authentik_sub> ...` + 2-of-3 Root `packsync-srv cosign` (no `.env` edits, container restarts, or client rebuilds required; the legacy `manage-keys.sh` helper is deprecated).
   - Each maintainer seeds their verified local trust cache once (`packsync-srv trust init --server https://packs.nocturn9x.space --root-keys ./packsync-root.json`), then publishes via:
     - **Web UI drag-and-drop:** Build a `.psbundle` locally (`packsync-srv bundle ...` or `packsync-srv sign ...`) and upload it in `https://packs.nocturn9x.space/admin`, **or**
     - **Direct CLI push:** Mint a scoped short-lived CLI token in `/admin` (`pack-publish`, `client-release`, or `trust-admin`) and run `packsync-srv push ...` / `packsync-srv cosign --push ...` directly from their workstation.

6. **Production security notes:**
   - **Never expose `data/` via a generic static web server.** `data/` contains internal state (`.packsync.db`, `draft-blobs/`, `publish.log`, `.gc-state.json`, `tmp/`). Always serve through `packsync-srv serve` (behind `nginx.conf` or `Caddyfile`), or if syncing to a static host, only copy `blobs/`, `packs/`, `client/`, `index.html`, and `packsync-installer.jar`.
   - **Offboarding a maintainer:** Remove them from the Authentik group, revoke their active sessions and CLI tokens in one command (`packsync-srv sessions revoke --sub <authentik_sub> --with-tokens --data ./data` or `--user <username>`), and revoke their operational key remotely via `packsync-srv keyset propose --server https://packs.nocturn9x.space --revoke <key_id> ...` + 2-of-3 Root `cosign --push` (takes effect immediately across both server and all clients without rebuilding `packsync.jar`; if they held a cold Root key, also rotate Root via `packsync-srv root propose --remove <root_key_id> ...`).
   - **Pomni host hardening (Rocky Linux 10.2):** The container uses a shell-less, rootless `distroless/cc-debian12:nonroot` image (UID/GID `65532:65532`). Own the bind-mounted `data/` directory as `65532:65532`, keep `:Z` / `:ro,Z` SELinux labels on mounts, restrict the published port (`10.0.0.14:8089`) in `firewalld` strictly to Heimdall (`10.0.0.4/32`) and Pyra (`10.0.0.5/32`), and optionally pass secrets via `SESSION_SECRET_FILE` / `OIDC_CLIENT_SECRET_FILE` instead of raw env vars.
