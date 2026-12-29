# Production Deployment & Operations (`server/deploy/`)

`server/deploy/` contains hardened production templates for running `packsync-srv` in a shell-less, rootless distroless container behind Nginx or Caddy with Authentik OIDC authentication.

> Looking for a full end-to-end walkthrough with concrete example values (from offline 2-of-3 Root ceremony through 0-click Forge migration)? See the [**Complete Setup & Migration Guide**](setup-guide.md).

---

## 1. Authentik OIDC Setup

1. **Create a maintainer group in Authentik:**
   - **Directory → Groups → Create**: e.g. `packsync-maintainers`.
   - Add all trusted pack maintainers to this group.

2. **Create an OAuth2/OpenID Provider in Authentik:**
   - **Applications → Providers → Create → OAuth2/OpenID Provider**
   - **Client type:** `Confidential` (recommended) or `Public` (PKCE S256 is always enforced)
   - **Redirect URIs (Strict):** `https://packs.example.com/auth/callback`
   - **Signing Key:** Select an RS256/ES256 signing certificate
   - **Scopes:** include `openid`, `email`, `profile`, and `groups` (Authentik's default profile scope or a custom property mapping returning `request.user.ak_groups`).

3. **Create the Application in Authentik:**
   - **Applications → Applications → Create** (Slug: `packsync`, Launch URL: `https://packs.example.com/admin`).
   - Optionally bind a group policy for `packsync-maintainers` at the Authentik application level as defense-in-depth (`packsync-srv` also enforces `OIDC_REQUIRED_GROUP` fail-closed on every session and CLI token).

---

## 2. Bootstrap TUF-lite Trust (Offline, Zero Private Keys on Server)

Before starting `packsync-srv` in production, initialize the offline 2-of-3 cold Root trust anchor (`packsync-root.json`):

```sh
# Each of 3 maintainers generates an offline cold Root keypair and a daily operational keypair:
packsync-srv keygen --out ~/keys/m1-root.key --pub-out ./m1-root.pub.json --label "m1-root"
packsync-srv keygen --out ~/keys/m1-op.key   --pub-out ./m1-op.pub.json   --label "m1-op"

# Assemble Root v1 and 2-of-3 co-sign, exporting the pinned trust anchor `packsync-root.json`:
packsync-srv root init --origin https://packs.example.com --threshold 2 \
  --pub-key ./m2-root.pub.json --pub-key ./m3-root.pub.json --key ~/keys/m1-root.key \
  -o root-v1.psproposal
packsync-srv cosign root-v1.psproposal --key ~/keys/m2-root.key --raw-out ./packsync-root.json
```

1. Mount `packsync-root.json` read-only into the container at `/config/packsync-root.json` (`PACKSYNC_ROOT_KEYS`). Production `serve` refuses startup if `PACKSYNC_ROOT_KEYS` is missing, invalid, or mismatched with `PUBLIC_BASE_URL`.
2. Bake `packsync-root.json` into `packsync.jar` via `./build.sh --root ./packsync-root.json`.
3. Commit `root-v1.psproposal` and your initial 2-of-3 signed `/client/keys.json` operational keyset (with `--principal sub:<authentik_sub>` bindings) via `/admin` → **Client & Keys** (or `packsync-srv cosign --push`).

---

## 3. Container & Environment Configuration

`server/deploy/Dockerfile` builds a multi-stage shell-less, rootless `gcr.io/distroless/cc-debian12:nonroot` image (UID/GID `65532:65532`) with a built-in `packsync-srv healthcheck` probe.

`server/deploy/docker-compose.yml` configures `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, bounded CPU/RAM/PIDs, and a `noexec,nosuid` `/tmp` tmpfs.

### Host Prep & Firewall Hardening
```sh
sudo mkdir -p ./data
sudo chmod 0700 ./data
sudo chown -R 65532:65532 ./data
# Prefer 0400 secret files owned by 65532:65532 mounted :ro,Z under /run/secrets/
# (keeps OIDC_CLIENT_SECRET and SESSION_SECRET out of `docker inspect`).
# Keep .env (mode 0600) outside git and outside ./data.
```

> **IMPORTANT (Docker + `firewalld` & `PACKSYNC_TRUSTED_PROXIES`):** Docker publishes container ports via `PREROUTING` DNAT + `FORWARD` (`DOCKER-USER` → `DOCKER`), which **bypasses `firewalld` `INPUT` rich rules**. The recommended fix is to filter in the **`DOCKER-USER`** chain allowing only your reverse-proxy peers (e.g. `10.0.0.4/32` and `10.0.0.5/32`), which preserves real proxy peer IPs matching `PACKSYNC_TRUSTED_PROXIES`. (If you instead bind `127.0.0.1:8089:8080` behind a host `systemd-socket-proxyd` relay, the container sees the Docker bridge gateway IP as TCP peer, so pin a dedicated Compose bridge subnet and add strictly that single gateway `/32` to `PACKSYNC_TRUSTED_PROXIES`.) Never include broad `172.16.0.0/12` in `PACKSYNC_TRUSTED_PROXIES` on multi-tenant Docker hosts. Note that enabling `"selinux-enabled": true` in `/etc/docker/daemon.json` enforces `container_t` confinement globally across **all** containers on the host—audit existing bind mounts for `:z`/`:Z` labels before flipping it on a multi-workload host. Finally, install `server/deploy/packsync-gc.service` + `packsync-gc.timer` for automated daily GC and integrity checks.

### Key Environment Variables

| Variable | Required | Description |
|---|---|---|
| `PUBLIC_BASE_URL` | Yes | Canonical `https://` public URL (e.g. `https://packs.example.com`) |
| `PACKSYNC_ROOT_KEYS` | Yes (prod) | Path to read-only mounted `packsync-root.json` |
| `OIDC_ISSUER_URL` | For `/admin` | Authentik OIDC issuer URL (e.g. `https://auth.example.com/application/o/packsync/`) |
| `OIDC_CLIENT_ID` | For `/admin` | OIDC client ID |
| `OIDC_CLIENT_SECRET` / `OIDC_CLIENT_SECRET_FILE` | Confidential | OIDC client secret (`_FILE` preferred for Docker secrets) |
| `OIDC_REQUIRED_GROUP` | For `/admin` | Mandatory group name (default `packsync-maintainers`; empty fails closed) |
| `OIDC_GROUPS_CLAIM` | No | JWT/userinfo groups claim name (default `groups`) |
| `SESSION_SECRET` / `SESSION_SECRET_FILE` | Yes (prod) | >= 32-char secret for AES-256-GCM session cookies (`openssl rand -hex 32`) |
| `PACKSYNC_TRUST_PROXY` | Behind proxy | Set `"true"` to honor `X-Real-IP` / rightmost `X-Forwarded-For` from trusted proxies |
| `PACKSYNC_TRUSTED_PROXIES` | Behind proxy | Comma-separated IP/CIDR allowlist of reverse-proxy peers |
| `PACKSYNC_MAX_DRAFT_BLOB_BYTES` | No | Disk quota for `data/draft-blobs/` (default 2 GiB) |
| `PACKSYNC_MAX_TMP_BYTES` | No | Disk quota for `data/tmp/` (default 2 GiB) |
| `PACKSYNC_AUTH_RATE_LIMIT` | No | Per-IP req/min limit on `/auth/*` and `/admin` |
| `PACKSYNC_ADMIN_RATE_LIMIT` | No | Per-IP req/min limit on `/api/admin/*` and `/auth/logout` |
| `PACKSYNC_CLI_TOKEN_RETENTION_DAYS` | No | Days to retain expired/revoked CLI tokens in SQLite (`0` = forever) |

> Prefer binding maintainers' Authentik `sub:` principals directly inside signed `/client/keys.json` (`--principal sub:<authentik_sub>`). Because `/client/keys.json` is public, use opaque `sub:` IDs rather than `user:<username>`.

---

## 4. Reverse Proxy (`nginx.conf` / `Caddyfile`)

Both `server/deploy/nginx.conf` and `server/deploy/Caddyfile` enforce:
- HTTPS with HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`
- `GET`/`HEAD`-only on public endpoints; `/healthz` never exposed externally
- Unbuffered, uncompressed streaming on `/files/<sha256>`, `/packsync-installer.jar`, `pack.mrpack`, `prism.zip`, and `/api/admin/download/packsync-srv`
- Unbuffered long-lived streaming on `/api/admin/events` (SSE)
- Scoped request body caps: 2 MiB default, 96 MiB on `/api/admin/client/proposal/*`, 256 MiB on `/api/admin/drafts/upload`, 1 GiB on `/api/admin/drafts/import-mrpack`, 2 GiB on `/api/admin/blobs/*` and `/api/admin/bundle/*`

> **Never expose `data/` via a generic static web server.** Always proxy through `packsync-srv serve`, or if mirroring to a static host, sync only `blobs/`, `packs/`, `client/`, `index.html`, and `packsync-installer.jar`.

---

## 5. Multi-Maintainer Operations

### Adding a Maintainer
1. Add them to your Authentik `packsync-maintainers` group.
2. They log into `/admin`, click **Download packsync-srv** (if on Linux x86_64) or build from source, and generate their offline operational keypair:
   ```sh
   packsync-srv keygen --out ~/keys/op.key --pub-out op.pub.json --label "friend-op"
   ```
3. Propose adding their key + Authentik `sub:` and 2-of-3 co-sign with cold Root keys:
   ```sh
   packsync-srv keyset propose --server https://packs.example.com \
     --add op.pub.json --roles pack,index --principal sub:<authentik_sub> \
     --key ~/keys/m1-root.key -o keys-next.psproposal
   packsync-srv cosign keys-next.psproposal --key ~/keys/m2-root.key \
     --push --server https://packs.example.com --token-env PACKSYNC_PUSH_TOKEN
   ```
4. They seed their workstation trust cache once:
   ```sh
   packsync-srv trust init --server https://packs.example.com --root-keys ./packsync-root.json
   ```

### Offboarding a Maintainer
1. Remove them from the Authentik `packsync-maintainers` group.
2. Revoke all active Admin UI sessions and CLI push tokens immediately:
   ```sh
   packsync-srv sessions revoke --sub <authentik_sub> --with-tokens --data ./data
   ```
3. Revoke their operational key via a 2-of-3 Root-signed keyset proposal (takes effect immediately across the server and all players on next launch without rebuilding `packsync.jar`):
   ```sh
   packsync-srv keyset propose --server https://packs.example.com \
     --revoke <key_id> --key ~/keys/m1-root.key -o keys-revoke.psproposal
   packsync-srv cosign keys-revoke.psproposal --key ~/keys/m2-root.key \
     --push --server https://packs.example.com --token-env PACKSYNC_PUSH_TOKEN
   ```
4. **Tighten revocation latency for offline/MITM'd clients:** Because clients fall back to their cached `/client/keys.json` on transient network errors until its `expires` timestamp, set `min_keys_revision` to the new revoked keyset revision in your next signed pack manifest (`pack.json`) after any emergency key revocation so clients immediately fail closed if an attacker withholds `/client/keys.json`. Keep routine `keys.json` expiry moderate (90–180 days, renewing when `/admin` displays the `< 30d` warning).
5. If they also held a cold Root key, rotate Root via `packsync-srv root propose --remove <root_key_id> ...` (see [Self-Update Architecture & Runbook](self-update.md)).
