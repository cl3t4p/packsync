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
   PACKSYNC_PUB_KEYS=/config/packsync-keys.json
   OIDC_ISSUER_URL=https://auth.nocturn9x.space/application/o/packsync/
   OIDC_CLIENT_ID=<from Authentik>
   OIDC_CLIENT_SECRET=<from Authentik>
   OIDC_REQUIRED_GROUP=packsync-maintainers
   OIDC_GROUPS_CLAIM=groups
   SESSION_SECRET=<openssl rand -hex 32>
   # Preferred: bind immutable Authentik `sub:` principals inside signed `/client/keys.json` (`--principal sub:<authentik_sub>`).
   # Legacy fallback before `/client/keys.json` defines `principals`:
   # PACKSYNC_KEY_BINDINGS=sub:<your_authentik_sub>=<your_key_id>,sub:<friend1_sub>=<friend1_key_id>
   ```

5. **Multi-maintainer workflow (zero private keys on the server):**
   - Each maintainer generates their own encrypted key locally:
     ```sh
     packsync-srv keygen --out ~/packsync-signing.key --pub-out friend-pub.json --label "friend1"
     ```
   - Merge all maintainers' public key entries into one `packsync-keys.json`, mount it read-only at `/config/packsync-keys.json` on the server, and bake it into `packsync.jar` via `./build.sh`.
   - Maintainers can then either:
     - Build a `.psbundle` locally (`packsync-srv bundle ...`) and drag-and-drop it in `https://packs.nocturn9x.space/admin`, **or**
     - Mint a 15-minute CLI push token in `/admin` and run `packsync-srv push ...` directly from their workstation.

6. **Production security notes:**
   - **Never expose `data/` via a generic static web server.** `data/` contains internal state (`.packsync.db`, `draft-blobs/`, `publish.log`, `.gc-state.json`, `tmp/`). Always serve through `packsync-srv serve` (behind `nginx.conf` or `Caddyfile`), or if syncing to a static host, only copy `blobs/`, `packs/`, `index.html`, and `packsync-installer.jar`.
   - **Offboarding a maintainer:** Remove them from the Authentik group, revoke their active sessions and CLI tokens in one command (`packsync-srv sessions revoke --sub <authentik_sub> --with-tokens --data ./data` or `--user <username>`), remove their key from `packsync-keys.json`, and rebuild `packsync.jar`.
   - **Pomni host hardening (Rocky Linux 10.2):** The container uses a shell-less, rootless `distroless/cc-debian12:nonroot` image (UID/GID `65532:65532`). Own the bind-mounted `data/` directory as `65532:65532`, keep `:Z` / `:ro,Z` SELinux labels on mounts, restrict the published port (`10.0.0.14:8089`) in `firewalld` strictly to Heimdall (`10.0.0.4/32`) and Pyra (`10.0.0.5/32`), and optionally pass secrets via `SESSION_SECRET_FILE` / `OIDC_CLIENT_SECRET_FILE` instead of raw env vars.
