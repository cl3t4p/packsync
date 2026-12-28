#!/usr/bin/env bash
# DEPRECATED: manage-keys.sh — Legacy static packsync-keys.json management helper.
#
# Dynamic operational key management has moved natively into packsync (TUF-lite
# /client/root/* + /client/keys.json with signed OIDC `principals` bindings):
#   - Initialize Root v1:       packsync-srv root init ... && packsync-srv cosign ... --raw-out packsync-root.json
#   - Add/rotate/revoke keys:   packsync-srv keyset propose --server https://... ... && packsync-srv cosign ... --push
#   - Inspect live keys:        /admin -> Client & Keys  or  packsync-srv trust status
#
# This script is retained ONLY for legacy static `packsync-keys.json` transitions and
# will be removed after migration to PACKSYNC_ROOT_KEYS + /client/keys.json completes.

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

KEYS_FILE="${PACKSYNC_KEYS_FILE:-$DEFAULT_REPO_ROOT/packsync-keys.json}"
COMPOSE_FILE="${PACKSYNC_COMPOSE_FILE:-$SCRIPT_DIR/docker-compose.yml}"
COMPOSE_SERVICE="${PACKSYNC_COMPOSE_SERVICE:-packsync}"
DATA_DIR="${PACKSYNC_DATA_DIR:-$DEFAULT_REPO_ROOT/data}"
BACKUP_DIR="${PACKSYNC_KEY_BACKUPS:-}"
HEALTH_TIMEOUT="${PACKSYNC_HEALTH_TIMEOUT:-60}"
PACKSYNC_SRV_BIN="${PACKSYNC_SRV_BIN:-}"

NO_RELOAD=0
SKIP_VERIFY=0
FORCE=0
ASSUME_YES=0
DRY_RUN=0

TMP_ROOT=""
cleanup() {
    if [[ -n "$TMP_ROOT" && -d "$TMP_ROOT" ]]; then
        rm -rf -- "$TMP_ROOT" || true
    fi
    return 0
}
trap cleanup EXIT

ensure_tmp_root() {
    if [[ -z "$TMP_ROOT" ]]; then
        TMP_ROOT="$(mktemp -d)"
        chmod 0755 "$TMP_ROOT"
    fi
}

make_tmp_dir() {
    ensure_tmp_root
    local d
    d="$(mktemp -d "$TMP_ROOT/work.XXXXXX")"
    chmod 0755 "$d"
    printf '%s\n' "$d"
}

die() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

warn() {
    printf 'warning: %s\n' "$*" >&2
}

info() {
    printf '%s\n' "$*"
}

need_python() {
    command -v python3 >/dev/null 2>&1 || die "python3 is required"
}

usage() {
    cat <<USAGE_EOF
Usage: $(basename "$0") [global options] <command> [args...]

Commands:
  list                                  List trusted keys (and check live container drift)
  show <key_id|label>                   Show detailed metadata for a key
  add <pub-key.json> [--label <name>]   Validate and add public key(s), then reload container
  revoke <key_id|label>                 Remove a trusted key (alias: remove), verify, and reload
  rotate <old> <new-pub.json> [opts]    Rotate a key (--label <name>, --keep-old for dual-sign transition)
  relabel <key_id|label> <new-label>    Change a key's human-readable label and reload
  verify                                Run packsync-srv verify against data/ and packsync-keys.json
  reload                                Force-recreate container to load current packsync-keys.json
  backups                               List timestamped backups of packsync-keys.json
  restore <backup-file>                 Validate and restore a previous packsync-keys.json backup

Global options:
  --keys <path>          Path to packsync-keys.json (default: $KEYS_FILE)
  --compose-file <path>  Path to docker-compose.yml (default: $COMPOSE_FILE)
  --service <name>       Compose service name (default: $COMPOSE_SERVICE)
  --data <path>          Path to packsync data/ dir (default: $DATA_DIR)
  --backup-dir <path>    Directory for backups (default: <keys-dir>/.packsync-key-backups)
  --timeout <secs>       Healthcheck wait timeout after reload (default: $HEALTH_TIMEOUT)
  --no-reload            Modify packsync-keys.json only; skip Docker container recreation
  --skip-verify          Skip pre-flight packsync-srv verify on revoke/rotate
  --force                Proceed even if pre-flight verify reports manifests relying on removed key
  -y, --yes              Skip interactive confirmation prompts
  --dry-run              Validate and preview changes without modifying files or containers
  -h, --help             Show this help message

Examples:
  $(basename "$0") list
  $(basename "$0") add ./alice-pub.json --label alice
  $(basename "$0") rotate Neto ./neto-new-pub.json --keep-old
  $(basename "$0") revoke 1f15095a2c7cd5089f243c586e795b99
  $(basename "$0") --no-reload --dry-run revoke Neto
USAGE_EOF
}

# Parse global options (allowed before or after subcommand)
ARGS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --keys)
            [[ $# -ge 2 ]] || die "--keys requires a path"
            KEYS_FILE="$2"; shift 2 ;;
        --compose-file)
            [[ $# -ge 2 ]] || die "--compose-file requires a path"
            COMPOSE_FILE="$2"; shift 2 ;;
        --service)
            [[ $# -ge 2 ]] || die "--service requires a name"
            COMPOSE_SERVICE="$2"; shift 2 ;;
        --data)
            [[ $# -ge 2 ]] || die "--data requires a path"
            DATA_DIR="$2"; shift 2 ;;
        --backup-dir)
            [[ $# -ge 2 ]] || die "--backup-dir requires a path"
            BACKUP_DIR="$2"; shift 2 ;;
        --timeout)
            [[ $# -ge 2 ]] || die "--timeout requires seconds"
            HEALTH_TIMEOUT="$2"; shift 2 ;;
        --no-reload)
            NO_RELOAD=1; shift ;;
        --skip-verify)
            SKIP_VERIFY=1; shift ;;
        --force)
            FORCE=1; shift ;;
        -y|--yes)
            ASSUME_YES=1; shift ;;
        --dry-run)
            DRY_RUN=1; shift ;;
        -h|--help)
            usage; exit 0 ;;
        --)
            shift
            while [[ $# -gt 0 ]]; do ARGS+=("$1"); shift; done ;;
        *)
            ARGS+=("$1"); shift ;;
    esac
done

[[ ${#ARGS[@]} -ge 1 ]] || { usage >&2; exit 2; }
CMD="${ARGS[0]}"
CMD_ARGS=("${ARGS[@]:1}")

warn "DEPRECATED: manage-keys.sh only manages legacy static packsync-keys.json. Use native TUF-lite key management ('packsync-srv keyset propose' + 'packsync-srv cosign --push' or /admin -> Client & Keys) instead."
ensure_tmp_root
need_python

KEYS_DIR="$(cd -- "$(dirname -- "$KEYS_FILE")" && pwd)"
KEYS_FILE="$KEYS_DIR/$(basename -- "$KEYS_FILE")"
if [[ -z "$BACKUP_DIR" ]]; then
    BACKUP_DIR="$KEYS_DIR/.packsync-key-backups"
fi

# Locate a native packsync-srv binary if available (optional; falls back to Docker image)
find_native_bin() {
    if [[ -n "$PACKSYNC_SRV_BIN" && -x "$PACKSYNC_SRV_BIN" ]]; then
        printf '%s\n' "$PACKSYNC_SRV_BIN"
        return 0
    fi
    if command -v packsync-srv >/dev/null 2>&1; then
        command -v packsync-srv
        return 0
    fi
    local cand
    for cand in \
        "$DEFAULT_REPO_ROOT/server/target/release/packsync-srv" \
        "$DEFAULT_REPO_ROOT/server/target/debug/packsync-srv"; do
        if [[ -x "$cand" ]]; then
            printf '%s\n' "$cand"
            return 0
        fi
    done
    return 1
}

have_docker_compose() {
    command -v docker >/dev/null 2>&1 \
        && [[ -f "$COMPOSE_FILE" ]] \
        && docker compose version >/dev/null 2>&1
}

confirm() {
    local prompt="$1"
    if [[ "$ASSUME_YES" -eq 1 || "$DRY_RUN" -eq 1 ]]; then
        return 0
    fi
    if [[ ! -t 0 ]]; then
        die "Refusing interactive mutation without TTY (pass --yes to confirm)"
    fi
    local ans
    read -r -p "$prompt [y/N]: " ans
    case "$ans" in
        y|Y|yes|YES) return 0 ;;
        *) info "Aborted."; exit 1 ;;
    esac
}

# Validate a packsync-keys.json file or incoming public key file strictly in Python.
# Verifies format, rejects private keys, verifies exact Ed25519 (32B) & ML-DSA-87 (2592B) lengths,
# and verifies key_id == sha256("packsync-key-v1\0" || ed25519 || ml_dsa_87)[:32].
python_keys_helper() {
    python3 - "$@" <<'PY'
import base64
import hashlib
import json
import os
import sys
import tempfile

KEYSET_FORMAT = "packsync-keys-v1"
HYBRID_ALG = "ed25519+ml-dsa-87"
ED25519_LEN = 32
MLDSA87_LEN = 2592


def fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def reject_private_key(obj: dict, path: str) -> None:
    fmt = obj.get("format", "")
    if isinstance(fmt, str) and "signing-key" in fmt:
        fail(f"{path} looks like a PRIVATE signing key ({fmt}); NEVER pass private keys to this script!")
    if any(k in obj for k in ("ciphertext", "nonce", "salt", "argon2", "kdf", "encrypted")):
        fail(f"{path} contains private-key/encryption fields; pass a PUBLIC key bundle (packsync-keys-v1) instead!")


def validate_entry(entry: dict, idx: int, path: str) -> dict:
    if not isinstance(entry, dict):
        fail(f"{path}: keys[{idx}] is not a JSON object")
    alg = entry.get("alg")
    if alg != HYBRID_ALG:
        fail(f"{path}: keys[{idx}] has unsupported alg '{alg}' (expected '{HYBRID_ALG}')")
    for field in ("key_id", "ed25519", "ml_dsa_87"):
        val = entry.get(field)
        if not isinstance(val, str) or not val:
            fail(f"{path}: keys[{idx}] missing string field '{field}'")
    try:
        ed = base64.b64decode(entry["ed25519"], validate=True)
    except Exception as e:
        fail(f"{path}: keys[{idx}] invalid base64 in ed25519: {e}")
    try:
        ml = base64.b64decode(entry["ml_dsa_87"], validate=True)
    except Exception as e:
        fail(f"{path}: keys[{idx}] invalid base64 in ml_dsa_87: {e}")
    if len(ed) != ED25519_LEN:
        fail(f"{path}: keys[{idx}] ed25519 length is {len(ed)} bytes (expected {ED25519_LEN})")
    if len(ml) != MLDSA87_LEN:
        fail(f"{path}: keys[{idx}] ml_dsa_87 length is {len(ml)} bytes (expected {MLDSA87_LEN})")
    expected_id = hashlib.sha256(b"packsync-key-v1\x00" + ed + ml).hexdigest()[:32]
    if entry["key_id"] != expected_id:
        fail(
            f"{path}: keys[{idx}] key_id mismatch: declared '{entry['key_id']}', "
            f"derived '{expected_id}'"
        )
    out = {
        "key_id": expected_id,
        "alg": HYBRID_ALG,
    }
    lbl = entry.get("label")
    if lbl is not None:
        if not isinstance(lbl, str):
            fail(f"{path}: keys[{idx}] label must be a string")
        lbl = lbl.strip()
        if lbl:
            out["label"] = lbl
    out["ed25519"] = base64.b64encode(ed).decode("ascii")
    out["ml_dsa_87"] = base64.b64encode(ml).decode("ascii")
    return out


def load_bundle(path: str, allow_single: bool = False) -> list[dict]:
    try:
        with open(path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except FileNotFoundError:
        fail(f"file not found: {path}")
    except Exception as e:
        fail(f"failed to parse JSON {path}: {e}")
    if not isinstance(raw, dict):
        fail(f"{path}: top-level JSON must be an object")
    reject_private_key(raw, path)
    if raw.get("format") == KEYSET_FORMAT:
        keys = raw.get("keys")
        if not isinstance(keys, list) or not keys:
            fail(f"{path}: 'keys' must be a non-empty array")
        parsed = [validate_entry(e, i, path) for i, e in enumerate(keys)]
    elif allow_single and "ed25519" in raw and "ml_dsa_87" in raw:
        parsed = [validate_entry(raw, 0, path)]
    else:
        fail(f"{path}: unsupported format '{raw.get('format')}' (expected '{KEYSET_FORMAT}')")
    seen = set()
    for k in parsed:
        if k["key_id"] in seen:
            fail(f"{path}: duplicate key_id '{k['key_id']}'")
        seen.add(k["key_id"])
    return parsed


def resolve_selector(keys: list[dict], selector: str) -> dict:
    exact_id = [k for k in keys if k["key_id"] == selector]
    if len(exact_id) == 1:
        return exact_id[0]
    if len(selector) >= 8 and all(c in "0123456789abcdefABCDEF" for c in selector):
        pref = [k for k in keys if k["key_id"].startswith(selector.lower())]
        if len(pref) == 1:
            return pref[0]
        if len(pref) > 1:
            fail(f"ambiguous key_id prefix '{selector}' matches {len(pref)} keys")
    lbl_exact = [k for k in keys if k.get("label", "").lower() == selector.lower()]
    if len(lbl_exact) == 1:
        return lbl_exact[0]
    if len(lbl_exact) > 1:
        ids = ", ".join(k["key_id"] for k in lbl_exact)
        fail(f"ambiguous label '{selector}' matches multiple keys ({ids}); use exact key_id")
    fail(f"key '{selector}' not found in trusted keyset")


def write_bundle_atomic(path: str, keys: list[dict]) -> None:
    if not keys:
        fail("refusing to write an empty keyset")
    payload = json.dumps({"format": KEYSET_FORMAT, "keys": keys}, indent=2) + "\n"
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".packsync-keys.", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(payload)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def main() -> None:
    op = sys.argv[1]

    if op == "list":
        keys = load_bundle(sys.argv[2])
        print(f"{'KEY ID':<34} {'ALGORITHM':<19} LABEL")
        print(f"{'-'*34} {'-'*19} {'-'*20}")
        for k in keys:
            print(f"{k['key_id']:<34} {k['alg']:<19} {k.get('label', '(unlabeled)')}")

    elif op == "ids":
        keys = load_bundle(sys.argv[2])
        for k in sorted(keys, key=lambda x: x["key_id"]):
            print(k["key_id"])

    elif op == "show":
        keys = load_bundle(sys.argv[2])
        k = resolve_selector(keys, sys.argv[3])
        ed = base64.b64decode(k["ed25519"])
        ml = base64.b64decode(k["ml_dsa_87"])
        ml_fp = hashlib.sha256(ml).hexdigest()[:24]
        print(f"Key ID:       {k['key_id']}")
        print(f"Label:        {k.get('label', '(unlabeled)')}")
        print(f"Algorithm:    {k['alg']}")
        print(f"Ed25519:      {k['ed25519']} ({len(ed)} bytes)")
        print(f"ML-DSA-87:    {len(ml)} bytes (sha256 prefix: {ml_fp}...)")

    elif op == "resolve":
        keys = load_bundle(sys.argv[2])
        k = resolve_selector(keys, sys.argv[3])
        print(f"{k['key_id']}\t{k.get('label', '(unlabeled)')}")

    elif op == "validate":
        keys = load_bundle(sys.argv[2], allow_single=False)
        print(len(keys))

    elif op == "plan-add":
        keys_path, incoming_path, label_override, out_path = sys.argv[2:6]
        existing = load_bundle(keys_path) if os.path.isfile(keys_path) else []
        incoming = load_bundle(incoming_path, allow_single=True)
        if label_override and len(incoming) == 1:
            incoming[0]["label"] = label_override
        elif label_override and len(incoming) > 1:
            fail("--label can only be used when incoming file contains a single key")
        existing_ids = {k["key_id"] for k in existing}
        added = []
        for k in incoming:
            if k["key_id"] in existing_ids:
                fail(f"key '{k['key_id']}' ({k.get('label', 'unlabeled')}) is already present")
            existing.append(k)
            existing_ids.add(k["key_id"])
            added.append(k)
        write_bundle_atomic(out_path, existing)
        for k in added:
            print(f"ADD\t{k['key_id']}\t{k.get('label', '(unlabeled)')}")

    elif op == "plan-revoke":
        keys_path, selector, out_path = sys.argv[2:5]
        existing = load_bundle(keys_path)
        target = resolve_selector(existing, selector)
        remaining = [k for k in existing if k["key_id"] != target["key_id"]]
        if not remaining:
            fail("cannot revoke the last remaining trusted key")
        write_bundle_atomic(out_path, remaining)
        print(f"REVOKE\t{target['key_id']}\t{target.get('label', '(unlabeled)')}")

    elif op == "plan-rotate":
        keys_path, old_sel, new_path, label_override, keep_old, out_path = sys.argv[2:8]
        existing = load_bundle(keys_path)
        old_key = resolve_selector(existing, old_sel)
        incoming = load_bundle(new_path, allow_single=True)
        if len(incoming) != 1:
            fail(f"rotate expects exactly 1 new key in {new_path} (found {len(incoming)})")
        new_key = incoming[0]
        if label_override:
            new_key["label"] = label_override
        elif "label" not in new_key and "label" in old_key:
            new_key["label"] = old_key["label"]
        if new_key["key_id"] == old_key["key_id"]:
            fail("new key has the same key_id as the old key")
        if any(k["key_id"] == new_key["key_id"] for k in existing):
            fail(f"new key '{new_key['key_id']}' is already present in {keys_path}")
        if keep_old == "1":
            updated = list(existing) + [new_key]
            mode = "ROTATE_KEEP_OLD"
        else:
            updated = [new_key if k["key_id"] == old_key["key_id"] else k for k in existing]
            mode = "ROTATE_SWAP"
        write_bundle_atomic(out_path, updated)
        print(
            f"{mode}\t{old_key['key_id']}\t{old_key.get('label', '(unlabeled)')}\t"
            f"{new_key['key_id']}\t{new_key.get('label', '(unlabeled)')}"
        )

    elif op == "plan-relabel":
        keys_path, selector, new_label, out_path = sys.argv[2:6]
        new_label = new_label.strip()
        if not new_label:
            fail("new label must not be empty")
        existing = load_bundle(keys_path)
        target = resolve_selector(existing, selector)
        old_label = target.get("label", "(unlabeled)")
        for k in existing:
            if k["key_id"] == target["key_id"]:
                k["label"] = new_label
        write_bundle_atomic(out_path, existing)
        print(f"RELABEL\t{target['key_id']}\t{old_label}\t{new_label}")

    elif op == "check-env-binding":
        env_path, key_id = sys.argv[2:4]
        if not os.path.isfile(env_path):
            sys.exit(0)
        try:
            with open(env_path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if s.startswith("PACKSYNC_KEY_BINDINGS=") and key_id in s:
                        print("MATCH")
                        sys.exit(0)
        except OSError:
            pass

    else:
        fail(f"unknown internal op: {op}")


if __name__ == "__main__":
    main()
PY
}

# Run `packsync-srv verify` against a given keys file (either host binary or ephemeral container)
run_verify_with_keys() {
    local candidate_keys="$1"
    local native_bin
    if native_bin="$(find_native_bin)" && [[ -d "$DATA_DIR" && -r "$DATA_DIR" ]]; then
        "$native_bin" verify --data "$DATA_DIR" --pub "$candidate_keys"
        return $?
    fi
    if have_docker_compose; then
        local vdir
        vdir="$(make_tmp_dir)"
        cp -- "$candidate_keys" "$vdir/packsync-keys.json"
        chmod 0644 "$vdir/packsync-keys.json"
        docker compose -f "$COMPOSE_FILE" run --rm --no-deps \
            -v "$vdir:/verify-cfg:ro,Z" \
            "$COMPOSE_SERVICE" \
            verify --data /data --pub /verify-cfg/packsync-keys.json
        return $?
    fi
    warn "Neither local packsync-srv (with readable data/) nor Docker Compose is available; cannot run verify."
    return 2
}

preflight_verify_candidate() {
    local candidate_keys="$1"
    local action_desc="$2"
    if [[ "$SKIP_VERIFY" -eq 1 ]]; then
        return 0
    fi
    if [[ ! -d "$DATA_DIR" ]] && ! have_docker_compose; then
        return 0
    fi
    info "Running pre-flight integrity check against live pack data..."
    local rc=0
    local out=""
    set +e
    out="$(run_verify_with_keys "$candidate_keys" 2>&1)"
    rc=$?
    set -e
    if [[ "$rc" -eq 0 ]]; then
        info "Pre-flight verify passed: all published manifests and packs/index.json verify under the new keyset."
        return 0
    elif [[ "$rc" -eq 2 ]]; then
        return 0
    else
        warn "Pre-flight verify FAILED under the candidate keyset for $action_desc:"
        printf '%s\n' "$out" >&2
        if [[ "$FORCE" -eq 1 ]]; then
            warn "--force specified; proceeding despite verify failure (re-sign affected packs ASAP!)."
            return 0
        fi
        die "Aborting to avoid invalidating live packs. Re-sign with 'packsync-srv resign' first, or re-run with --force (e.g. emergency revocation)."
    fi
}

backup_keys() {
    if [[ ! -f "$KEYS_FILE" ]]; then
        return 0
    fi
    mkdir -p "$BACKUP_DIR"
    chmod 0700 "$BACKUP_DIR"
    local ts backup_path n=0
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    backup_path="$(printf '%s/packsync-keys.%s-%02d.json' "$BACKUP_DIR" "$ts" "$n")"
    while [[ -e "$backup_path" ]]; do
        n=$((n + 1))
        backup_path="$(printf '%s/packsync-keys.%s-%02d.json' "$BACKUP_DIR" "$ts" "$n")"
    done
    cp -p -- "$KEYS_FILE" "$backup_path"
    chmod 0600 "$backup_path"
    info "Backup saved: $backup_path"
}

commit_keys_file() {
    local staged="$1"
    local tmp_target
    tmp_target="$(mktemp "$KEYS_DIR/.packsync-keys.commit.XXXXXX")"
    cp -- "$staged" "$tmp_target"
    chmod 0644 "$tmp_target"
    mv -f -- "$tmp_target" "$KEYS_FILE"
    info "Updated $KEYS_FILE (mode 0644)"
}

check_key_bindings_hint() {
    local key_id="$1"
    local env_file
    for env_file in "$(dirname -- "$COMPOSE_FILE")/.env" "$DEFAULT_REPO_ROOT/.env"; do
        if [[ -f "$env_file" ]]; then
            if [[ "$(python_keys_helper check-env-binding "$env_file" "$key_id")" == "MATCH" ]]; then
                warn "Key ID $key_id is still referenced in PACKSYNC_KEY_BINDINGS inside $env_file — update it!"
            fi
        fi
    done
}

reload_container() {
    if [[ "$NO_RELOAD" -eq 1 ]]; then
        info "Skipping container reload (--no-reload)."
        return 0
    fi
    if ! have_docker_compose; then
        warn "Docker Compose not available (or $COMPOSE_FILE missing); skipped container reload."
        return 0
    fi
    info "Recreating '$COMPOSE_SERVICE' container to pick up new packsync-keys.json inode..."
    docker compose -f "$COMPOSE_FILE" up -d --force-recreate --no-deps "$COMPOSE_SERVICE"

    local cid
    cid="$(docker compose -f "$COMPOSE_FILE" ps -q "$COMPOSE_SERVICE")"
    [[ -n "$cid" ]] || die "Could not locate recreated container for service '$COMPOSE_SERVICE'"

    info "Waiting up to ${HEALTH_TIMEOUT}s for container to become healthy..."
    local elapsed=0 status=""
    while [[ "$elapsed" -lt "$HEALTH_TIMEOUT" ]]; do
        status="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid" 2>/dev/null || true)"
        case "$status" in
            healthy)
                info "Container '$COMPOSE_SERVICE' is healthy and using the updated keyset."
                return 0 ;;
            unhealthy|exited|dead)
                warn "Container '$COMPOSE_SERVICE' entered state: $status"
                docker compose -f "$COMPOSE_FILE" logs --tail=30 "$COMPOSE_SERVICE" >&2 || true
                die "Container failed healthcheck. Roll back with: $(basename "$0") restore <backup-file>" ;;
        esac
        sleep 2
        elapsed=$((elapsed + 2))
    done

    warn "Timed out waiting for healthy state (last status: ${status:-unknown})."
    docker compose -f "$COMPOSE_FILE" logs --tail=30 "$COMPOSE_SERVICE" >&2 || true
    die "Container did not become healthy within ${HEALTH_TIMEOUT}s."
}

check_container_drift() {
    if [[ "$NO_RELOAD" -eq 1 ]] || ! have_docker_compose; then
        return 0
    fi
    local cid
    cid="$(docker compose -f "$COMPOSE_FILE" ps -q "$COMPOSE_SERVICE" 2>/dev/null || true)"
    [[ -n "$cid" ]] || return 0
    local running
    running="$(docker inspect --format '{{.State.Running}}' "$cid" 2>/dev/null || echo false)"
    [[ "$running" == "true" ]] || { warn "Container '$COMPOSE_SERVICE' is not running."; return 0; }

    local container_ids host_ids
    if ! container_ids="$(docker compose -f "$COMPOSE_FILE" exec -T "$COMPOSE_SERVICE" \
            /usr/local/bin/packsync-srv keys list --pub /config/packsync-keys.json 2>/dev/null \
            | awk '/^[0-9a-f]{32}[[:space:]]/{print $1}' | sort)"; then
        return 0
    fi
    host_ids="$(python_keys_helper ids "$KEYS_FILE")"
    if [[ "$container_ids" == "$host_ids" ]]; then
        info ""
        info "Container status: '$COMPOSE_SERVICE' is IN SYNC with $KEYS_FILE"
    else
        info ""
        warn "DRIFT DETECTED: running container '$COMPOSE_SERVICE' has a different keyset than $KEYS_FILE!"
        warn "Run '$(basename "$0") reload' to recreate the container with the current key file."
    fi
}

cmd_list() {
    [[ -f "$KEYS_FILE" ]] || die "Key file not found: $KEYS_FILE"
    info "Trusted keys in $KEYS_FILE:"
    info ""
    python_keys_helper list "$KEYS_FILE"
    check_container_drift
}

cmd_show() {
    [[ ${#CMD_ARGS[@]} -eq 1 ]] || die "Usage: $(basename "$0") show <key_id|label>"
    [[ -f "$KEYS_FILE" ]] || die "Key file not found: $KEYS_FILE"
    python_keys_helper show "$KEYS_FILE" "${CMD_ARGS[0]}"
    local resolved kid
    resolved="$(python_keys_helper resolve "$KEYS_FILE" "${CMD_ARGS[0]}")"
    kid="${resolved%%$'\t'*}"
    local env_file
    for env_file in "$(dirname -- "$COMPOSE_FILE")/.env" "$DEFAULT_REPO_ROOT/.env"; do
        if [[ -f "$env_file" ]]; then
            if [[ "$(python_keys_helper check-env-binding "$env_file" "$kid")" == "MATCH" ]]; then
                info "Key binding:  referenced in PACKSYNC_KEY_BINDINGS ($env_file)"
            fi
        fi
    done
}

cmd_add() {
    local incoming="" label=""
    local i=0
    while [[ $i -lt ${#CMD_ARGS[@]} ]]; do
        case "${CMD_ARGS[$i]}" in
            --label)
                i=$((i + 1))
                [[ $i -lt ${#CMD_ARGS[@]} ]] || die "--label requires a value"
                label="${CMD_ARGS[$i]}" ;;
            -*) die "Unknown option for add: ${CMD_ARGS[$i]}" ;;
            *)
                [[ -z "$incoming" ]] || die "Unexpected extra argument: ${CMD_ARGS[$i]}"
                incoming="${CMD_ARGS[$i]}" ;;
        esac
        i=$((i + 1))
    done
    [[ -n "$incoming" ]] || die "Usage: $(basename "$0") add <pub-key.json> [--label <name>]"

    local tmpdir staged summary
    tmpdir="$(make_tmp_dir)"
    staged="$tmpdir/packsync-keys.json"
    summary="$(python_keys_helper plan-add "$KEYS_FILE" "$incoming" "$label" "$staged")"

    info "Planned addition to $KEYS_FILE:"
    while IFS=$'\t' read -r _ kid lbl; do
        info "  + $kid  ($lbl)"
    done <<< "$summary"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] No files or containers were modified."
        return 0
    fi

    confirm "Apply key addition and reload server?"
    backup_keys
    commit_keys_file "$staged"
    reload_container
    info ""
    info "Reminder: rebuild and distribute packsync.jar if players need to trust this new key immediately."
}

cmd_revoke() {
    [[ ${#CMD_ARGS[@]} -eq 1 ]] || die "Usage: $(basename "$0") revoke <key_id|label>"
    [[ -f "$KEYS_FILE" ]] || die "Key file not found: $KEYS_FILE"
    local selector="${CMD_ARGS[0]}"

    local tmpdir staged summary kid lbl
    tmpdir="$(make_tmp_dir)"
    staged="$tmpdir/packsync-keys.json"
    summary="$(python_keys_helper plan-revoke "$KEYS_FILE" "$selector" "$staged")"
    IFS=$'\t' read -r _ kid lbl <<< "$summary"

    info "Planned revocation from $KEYS_FILE:"
    info "  - $kid  ($lbl)"

    preflight_verify_candidate "$staged" "revoking $kid ($lbl)"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] No files or containers were modified."
        return 0
    fi

    confirm "Revoke key $kid ($lbl) and reload server?"
    backup_keys
    commit_keys_file "$staged"
    reload_container
    check_key_bindings_hint "$kid"
    info ""
    info "Reminder: players' existing packsync.jar still trusts baked-in keys until updated (or migrated to dynamic keys)."
}

cmd_rotate() {
    local old_sel="" new_file="" label="" keep_old=0
    local i=0
    while [[ $i -lt ${#CMD_ARGS[@]} ]]; do
        case "${CMD_ARGS[$i]}" in
            --label)
                i=$((i + 1))
                [[ $i -lt ${#CMD_ARGS[@]} ]] || die "--label requires a value"
                label="${CMD_ARGS[$i]}" ;;
            --keep-old)
                keep_old=1 ;;
            -*) die "Unknown option for rotate: ${CMD_ARGS[$i]}" ;;
            *)
                if [[ -z "$old_sel" ]]; then
                    old_sel="${CMD_ARGS[$i]}"
                elif [[ -z "$new_file" ]]; then
                    new_file="${CMD_ARGS[$i]}"
                else
                    die "Unexpected extra argument: ${CMD_ARGS[$i]}"
                fi ;;
        esac
        i=$((i + 1))
    done
    [[ -n "$old_sel" && -n "$new_file" ]] || die "Usage: $(basename "$0") rotate <old-key_id|label> <new-pub.json> [--label <name>] [--keep-old]"
    [[ -f "$KEYS_FILE" ]] || die "Key file not found: $KEYS_FILE"

    local tmpdir staged summary mode old_id old_lbl new_id new_lbl
    tmpdir="$(make_tmp_dir)"
    staged="$tmpdir/packsync-keys.json"
    summary="$(python_keys_helper plan-rotate "$KEYS_FILE" "$old_sel" "$new_file" "$label" "$keep_old" "$staged")"
    IFS=$'\t' read -r mode old_id old_lbl new_id new_lbl <<< "$summary"

    if [[ "$keep_old" -eq 1 ]]; then
        info "Planned zero-downtime rotation (Phase 1 — keeping old key for dual-sign transition):"
        info "  = $old_id  ($old_lbl)  [kept]"
        info "  + $new_id  ($new_lbl)  [added]"
    else
        info "Planned atomic key rotation (swapping old key out immediately):"
        info "  - $old_id  ($old_lbl)"
        info "  + $new_id  ($new_lbl)"
        preflight_verify_candidate "$staged" "rotating $old_id -> $new_id"
    fi

    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] No files or containers were modified."
        return 0
    fi

    confirm "Apply key rotation and reload server?"
    backup_keys
    commit_keys_file "$staged"
    reload_container

    if [[ "$keep_old" -eq 1 ]]; then
        info ""
        info "Next steps to finish rotation:"
        info "  1. Re-sign manifests with both keys (packsync-srv resign --key <old> --extra-key <new>)"
        info "  2. Update PACKSYNC_KEY_BINDINGS if used, and distribute updated packsync.jar"
        info "  3. Revoke the old key: $(basename "$0") revoke $old_id"
    else
        check_key_bindings_hint "$old_id"
        info ""
        info "Reminder: update PACKSYNC_KEY_BINDINGS (if used) and rebuild/distribute packsync.jar."
    fi
}

cmd_relabel() {
    [[ ${#CMD_ARGS[@]} -eq 2 ]] || die "Usage: $(basename "$0") relabel <key_id|label> <new-label>"
    [[ -f "$KEYS_FILE" ]] || die "Key file not found: $KEYS_FILE"

    local tmpdir staged summary kid old_lbl new_lbl
    tmpdir="$(make_tmp_dir)"
    staged="$tmpdir/packsync-keys.json"
    summary="$(python_keys_helper plan-relabel "$KEYS_FILE" "${CMD_ARGS[0]}" "${CMD_ARGS[1]}" "$staged")"
    IFS=$'\t' read -r _ kid old_lbl new_lbl <<< "$summary"

    info "Planned relabel in $KEYS_FILE:"
    info "  ~ $kid: '$old_lbl' -> '$new_lbl'"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] No files or containers were modified."
        return 0
    fi

    confirm "Apply label change and reload server?"
    backup_keys
    commit_keys_file "$staged"
    reload_container
}

cmd_verify() {
    [[ -f "$KEYS_FILE" ]] || die "Key file not found: $KEYS_FILE"
    local count
    count="$(python_keys_helper validate "$KEYS_FILE")"
    info "Keyset syntax & cryptographic key_id checks passed ($count keys)."
    run_verify_with_keys "$KEYS_FILE"
}

cmd_reload() {
    [[ -f "$KEYS_FILE" ]] || die "Key file not found: $KEYS_FILE"
    local count
    count="$(python_keys_helper validate "$KEYS_FILE")"
    info "Validated $KEYS_FILE ($count keys)."
    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would force-recreate '$COMPOSE_SERVICE' via $COMPOSE_FILE."
        return 0
    fi
    reload_container
}

cmd_backups() {
    if [[ ! -d "$BACKUP_DIR" ]]; then
        info "No backups directory yet ($BACKUP_DIR)."
        return 0
    fi
    local found=0 f count
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        found=1
        count="$(python_keys_helper validate "$f" 2>/dev/null || echo "INVALID")"
        printf '%-60s (%s keys)\n' "$f" "$count"
    done < <(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'packsync-keys.*.json' | sort -r)
    if [[ "$found" -eq 0 ]]; then
        info "No backups found in $BACKUP_DIR."
    fi
}

cmd_restore() {
    [[ ${#CMD_ARGS[@]} -eq 1 ]] || die "Usage: $(basename "$0") restore <backup-file>"
    local src="${CMD_ARGS[0]}"
    if [[ ! -f "$src" && -f "$BACKUP_DIR/$src" ]]; then
        src="$BACKUP_DIR/$src"
    fi
    [[ -f "$src" ]] || die "Backup file not found: $src"

    local count
    count="$(python_keys_helper validate "$src")"
    info "Validated backup $src ($count keys):"
    python_keys_helper list "$src"

    if [[ "$DRY_RUN" -eq 1 ]]; then
        info "[dry-run] Would restore $src -> $KEYS_FILE and reload server."
        return 0
    fi

    confirm "Restore $src to $KEYS_FILE and reload server?"
    backup_keys
    commit_keys_file "$src"
    reload_container
}

case "$CMD" in
    list)           cmd_list ;;
    show)           cmd_show ;;
    add)            cmd_add ;;
    revoke|remove)  cmd_revoke ;;
    rotate)         cmd_rotate ;;
    relabel)        cmd_relabel ;;
    verify)         cmd_verify ;;
    reload)         cmd_reload ;;
    backups)        cmd_backups ;;
    restore)        cmd_restore ;;
    *)              die "Unknown command '$CMD' (run '$(basename "$0") --help')" ;;
esac
