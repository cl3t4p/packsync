#!/usr/bin/env python3
"""End-to-end acceptance & security test suite for packsync-srv + packsync.jar."""
import base64
import concurrent.futures
import hashlib
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SRV = REPO / "server" / "target" / "release" / "packsync-srv"
JAR = REPO / "packsync.jar"
CORE_JAR = REPO / "packsync-core.jar"
BOOT_API_JAR = max((REPO / "client" / "boot-api" / "build" / "libs").glob("boot-api-*.jar"), key=lambda x: x.stat().st_mtime)
JAVA21 = Path("/usr/lib/jvm/java-21-openjdk/bin/java")
PASS = "test-passphrase-1234"


XDG_CACHE_PATH = None

def run(cmd, env=None, check=True, cwd=None):
    e = os.environ.copy()
    e["PACKSYNC_TEST_PASS"] = PASS
    if XDG_CACHE_PATH is not None:
        e["XDG_CACHE_HOME"] = str(XDG_CACHE_PATH)
    e.pop("DISPLAY", None)
    e.pop("WAYLAND_DISPLAY", None)
    if env:
        e.update(env)
    r = subprocess.run(cmd, capture_output=True, text=True, env=e, cwd=cwd)
    if check and r.returncode != 0:
        raise AssertionError(
            f"Command failed ({r.returncode}): {cmd}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}"
        )
    return r


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_mod_jar(path: Path, mod_id: str, env="*", depends=None, extra_content="", jij=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    meta = {
        "schemaVersion": 1,
        "id": mod_id,
        "version": "1.0.0",
        "environment": env,
        "depends": {"fabricloader": "*", **{d: "*" for d in (depends or [])}},
    }
    if jij:
        meta["jars"] = [{"file": f"META-INF/jars/{jname}"} for jname, _ in jij]
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("fabric.mod.json", json.dumps(meta))
        z.writestr(f"{mod_id}.txt", f"mod {mod_id} {extra_content}\n")
        for jname, jid in (jij or []):
            import io
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as nz:
                nz.writestr("fabric.mod.json", json.dumps({"schemaVersion": 1, "id": jid, "version": "1.0.0"}))
            z.writestr(f"META-INF/jars/{jname}", buf.getvalue())


def write_keyset_rev(tmp: Path, data: Path, base_url: str, root_sk: Path, op_pks: list[Path], rev: int):
    prop = tmp / f"keys-rev{rev}.psproposal"
    cmd = [
        str(SRV), "keyset", "propose",
        "--origin", base_url,
        "--revision", str(rev), "--client-threshold", "1",
        "--key", str(root_sk),
        "-o", str(prop),
        "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
    ]
    for pk in op_pks:
        cmd += ["--add", str(pk)]
    cmd += ["--roles", "client,pack,index"]
    run(cmd)
    env_json = json.loads(prop.read_text())["envelope"]
    (data / "client").mkdir(parents=True, exist_ok=True)
    (data / "client" / "keys.json").write_text(json.dumps(env_json, indent=2))


def sync_client(url: str, game_dir: Path, root: Path | None = None, jar: Path = JAR, java="java", check=True):
    cmd = [java]
    if root is not None:
        cmd.append(f"-Dpacksync.root={root}")
    cmd += ["-jar", str(jar), "sync", url, str(game_dir)]
    return run(cmd, check=check)


def http_status(url: str, method="GET"):
    req = urllib.request.Request(url, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, dict(r.headers.items()), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


def main():
    assert SRV.is_file(), f"Missing {SRV}"
    assert JAR.is_file(), f"Missing {JAR}"

    global XDG_CACHE_PATH
    tmp = Path(tempfile.mkdtemp(prefix="packsync-acceptance-"))
    XDG_CACHE_PATH = tmp / "xdg-cache"
    srv_proc = None
    try:
        port = free_port()
        base_url = f"http://127.0.0.1:{port}"
        data = tmp / "data"
        key_a = tmp / "key_a.enc"
        pub_a = tmp / "pub_a.json"
        packs_src = tmp / "packs-src"

        # ------------------------------------------------------------------
        # 0. Keygen + 0600 permissions + HTTPS refusal check
        # ------------------------------------------------------------------
        print("[0] Testing keygen, 0600 perms, and non-HTTPS refusal...")
        root_sk = tmp / "root.key"
        root_pk = tmp / "root.pub.json"
        pinned_root = tmp / "packsync-root.json"
        run([str(SRV), "keygen", "--out", str(root_sk), "--pub-out", str(root_pk),
             "--label", "root-1", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        run([str(SRV), "keygen", "--out", str(key_a), "--pub-out", str(pub_a),
             "--label", "primary", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        mode = stat.S_IMODE(key_a.stat().st_mode)
        assert mode == 0o600, f"expected 0600 on private key, got {oct(mode)}"
        root_prop = tmp / "root-v1.psproposal"
        run([
            str(SRV), "root", "init",
            "--origin", base_url, "--threshold", "1",
            "--pub-key", str(root_pk), "--key", str(root_sk),
            "-o", str(root_prop), "--raw-out", str(pinned_root),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        (data / "client" / "root").mkdir(parents=True, exist_ok=True)
        shutil.copy2(pinned_root, data / "client" / "root" / "1.json")
        write_keyset_rev(tmp, data, base_url, root_sk, [pub_a], rev=1)

        run([str(SRV), "example", str(packs_src)])
        pack1 = packs_src / "survival-1.21.1"

        bad_http = run([
            str(SRV), "publish", str(pack1), "--data", str(data),
            "--base-url", "http://packs.example.com",
            "--key", str(key_a), "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert bad_http.returncode != 0 and "https://" in bad_http.stderr.lower(), \
            f"Expected non-HTTPS refusal, got: {bad_http.stderr}"

        # Dry-run should not write data/packs
        dry = run([
            str(SRV), "publish", str(pack1), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a), "--dry-run",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "[DRY RUN]" in dry.stdout
        assert not (data / "packs" / "survival-1.21.1").exists()

        # Real publish (with --client-jar to exercise .mrpack, prism.zip, installer)
        run([
            str(SRV), "publish", str(pack1), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a),
            "--client-jar", str(JAR),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert (data / "index.html").is_file()
        assert (data / "publish.log").is_file()
        assert (data / "packsync-installer.jar").is_file()
        assert (data / "packs/survival-1.21.1/full/pack.mrpack").is_file()
        assert (data / "packs/survival-1.21.1/full/prism.zip").is_file()

        # Verify via server CLI
        run([str(SRV), "verify", "--data", str(data), "--root-keys", str(pinned_root), "--insecure-dev"])

        # Start built-in server
        srv_proc = subprocess.Popen(
            [str(SRV), "serve", "--data", str(data), "--listen", f"127.0.0.1:{port}", "--root-keys", str(pinned_root), "--insecure-dev"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        for _ in range(50):
            try:
                st, _, _ = http_status(f"{base_url}/packs/index.json")
                if st == 200:
                    break
            except Exception:
                time.sleep(0.05)
        else:
            raise AssertionError("Server did not start in time")

        full_url = f"{base_url}/packs/survival-1.21.1/full/manifest.json"
        lite_url = f"{base_url}/packs/survival-1.21.1/lite/manifest.json"
        potato_url = f"{base_url}/packs/survival-1.21.1/potato/manifest.json"

        # ------------------------------------------------------------------
        # 1. Fresh sync (Java 17 AND Java 21)
        # ------------------------------------------------------------------
        print("[1] Fresh sync (Java 17 & Java 21)...")
        g = tmp / "game1"
        r1 = sync_client(full_url, g, pinned_root)
        assert "0 failed" in r1.stdout, r1.stdout
        assert (g / "mods/iris-1.8.1.jar").is_file()
        assert (g / "config/sodium-options.json").read_text().strip() == '{"quality": "fancy"}'
        assert sha256(g / "mods/sodium-0.6.5.jar") == sha256(pack1 / "mods/sodium-0.6.5.jar")

        if JAVA21.is_file():
            g21 = tmp / "game21"
            r21 = sync_client(full_url, g21, pinned_root, java=str(JAVA21))
            assert "0 failed" in r21.stdout, r21.stdout

        # ------------------------------------------------------------------
        # 2. No-op sync
        # ------------------------------------------------------------------
        print("[2] No-op sync...")
        r2 = sync_client(full_url, g, pinned_root)
        assert "0 downloaded" in r2.stdout and "0 failed" in r2.stdout, r2.stdout

        # ------------------------------------------------------------------
        # 3. Update (replace & rename 1 mod)
        # ------------------------------------------------------------------
        print("[3] Update 1 mod...")
        (pack1 / "mods/sodium-0.6.5.jar").unlink()
        make_mod_jar(pack1 / "mods/sodium-0.6.6.jar", "sodium", "client", extra_content="v2")
        run([
            str(SRV), "publish", str(pack1), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        r3 = sync_client(full_url, g, pinned_root)
        assert "1 downloaded" in r3.stdout and "0 failed" in r3.stdout, r3.stdout
        assert not (g / "mods/sodium-0.6.5.jar").exists()
        assert (g / "mods/sodium-0.6.6.jar").is_file()

        # ------------------------------------------------------------------
        # 4. Remove a mod
        # ------------------------------------------------------------------
        print("[4] Remove a mod...")
        (pack1 / "mods/lithium-0.14.3.jar").unlink()
        run([
            str(SRV), "publish", str(pack1), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        r4 = sync_client(full_url, g, pinned_root)
        assert "1 removed" in r4.stdout and "0 failed" in r4.stdout, r4.stdout
        assert not (g / "mods/lithium-0.14.3.jar").exists()

        # ------------------------------------------------------------------
        # 5. Clean unlisted jars
        # ------------------------------------------------------------------
        print("[5] Clean unlisted jar...")
        (g / "mods/player-unlisted.jar").write_bytes(b"not in manifest")
        r5 = sync_client(full_url, g, pinned_root)
        assert not (g / "mods/player-unlisted.jar").exists()
        assert "0 failed" in r5.stdout

        # ------------------------------------------------------------------
        # 6. Integrity (corrupt blob + oversized blob + verify)
        # ------------------------------------------------------------------
        print("[6] Integrity: corrupt blob & verify...")
        sod_sha = sha256(pack1 / "mods/sodium-0.6.6.jar")
        blob_path = data / "blobs" / sod_sha
        orig_blob = blob_path.read_bytes()
        # Same length corruption -> SHA-256 mismatch
        corrupt = bytearray(orig_blob)
        corrupt[0] ^= 0xFF
        blob_path.write_bytes(bytes(corrupt))

        v_bad = run([str(SRV), "verify", "--data", str(data), "--root-keys", str(pinned_root), "--insecure-dev"], check=False)
        assert v_bad.returncode != 0 and "CORRUPT BLOB" in v_bad.stderr, v_bad.stderr

        g_bad = tmp / "game_corrupt"
        r6 = sync_client(full_url, g_bad, pinned_root, check=False)
        assert r6.returncode != 0 and "SHA-256 mismatch" in r6.stdout, r6.stdout
        assert not (g_bad / "mods/sodium-0.6.6.jar").exists()

        # Oversized blob -> Content-Length / size mismatch
        blob_path.write_bytes(orig_blob + b"EXTRA_BYTES")
        g_over = tmp / "game_oversize"
        r6b = sync_client(full_url, g_over, pinned_root, check=False)
        assert r6b.returncode != 0 and ("Content-Length mismatch" in r6b.stdout or "size" in r6b.stdout.lower()), r6b.stdout

        # Restore blob
        blob_path.write_bytes(orig_blob)
        run([str(SRV), "verify", "--data", str(data), "--root-keys", str(pinned_root), "--insecure-dev"])

        # ------------------------------------------------------------------
        # 7 & 8. Traversal, bad hashes, methods, and HTTP headers
        # ------------------------------------------------------------------
        print("[7 & 8] Path traversal, bad hashes, HTTP methods, and headers...")
        for bad_path in [
            "/files/../packs/index.json",
            "/files/ABC",
            f"/files/{sod_sha.upper()}",
            f"/files/{'0' * 64}",
            "/.publish.lock",
            "/publish.log",
        ]:
            st, _, _ = http_status(f"{base_url}{bad_path}")
            assert st == 404, f"Expected 404 for {bad_path}, got {st}"

        st_post, _, _ = http_status(f"{base_url}/packs/index.json", method="POST")
        assert st_post == 405, f"Expected 405 for POST, got {st_post}"

        st, hdrs, _ = http_status(f"{base_url}/files/{sod_sha}", method="HEAD")
        hdrs_l = {k.lower(): v for k, v in hdrs.items()}
        assert st == 200
        assert "immutable" in hdrs_l.get("cache-control", "")
        assert hdrs_l.get("content-type") == "application/octet-stream"
        assert hdrs_l.get("x-content-type-options") == "nosniff"

        for fresh_url in [full_url, f"{base_url}/packs/index.json"]:
            st, hdrs, _ = http_status(fresh_url, method="HEAD")
            hdrs_l = {k.lower(): v for k, v in hdrs.items()}
            assert st == 200
            assert "no-cache" in hdrs_l.get("cache-control", "")
            assert "application/json" in hdrs_l.get("content-type", "")

        # ------------------------------------------------------------------
        # 9. Atomicity under 20 parallel readers during republish loop
        # ------------------------------------------------------------------
        print("[9] Atomicity under 20 parallel readers during republish loop...")
        stop_evt = threading.Event()
        read_errors = []
        reads_ok = [0]

        def reader():
            while not stop_evt.is_set():
                try:
                    st, _, body = http_status(full_url)
                    if st != 200:
                        read_errors.append(f"HTTP {st}")
                        continue
                    env = json.loads(body.decode("utf-8"))
                    assert env["format"] == "packsync-signed-v1"
                    json.loads(base64.b64decode(env["payload_b64"]).decode("utf-8"))
                    reads_ok[0] += 1
                except Exception as ex:
                    read_errors.append(str(ex))

        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            futs = [ex.submit(reader) for _ in range(20)]
            for _ in range(4):
                run([
                    str(SRV), "publish", str(pack1), "--data", str(data),
                    "--base-url", base_url, "--key", str(key_a),
                    "--passphrase-env", "PACKSYNC_TEST_PASS",
                ])
            stop_evt.set()
            for f in futs:
                f.result()
        assert not read_errors, f"Atomicity failures: {read_errors[:5]}"
        assert reads_ok[0] > 50, f"Too few parallel reads: {reads_ok[0]}"

        # ------------------------------------------------------------------
        # 10 & 11. Variants + Overlay + Switching full <-> lite + Removed variant
        # ------------------------------------------------------------------
        print("[10 & 11] Variants, overlays, and full <-> lite switching...")
        g_sw = tmp / "game_switch"
        assert "0 failed" in sync_client(full_url, g_sw, pinned_root).stdout
        assert (g_sw / "mods/iris-1.8.1.jar").is_file()
        assert (g_sw / "config/sodium-options.json").read_text().strip() == '{"quality": "fancy"}'

        assert "0 failed" in sync_client(lite_url, g_sw, pinned_root).stdout
        assert not (g_sw / "mods/iris-1.8.1.jar").exists()
        assert not (g_sw / "mods/distanthorizons-2.3.0.jar").exists()
        assert (g_sw / "config/sodium-options.json").read_text().strip() == '{"quality": "fast"}'

        assert "0 failed" in sync_client(full_url, g_sw, pinned_root).stdout
        assert (g_sw / "mods/iris-1.8.1.jar").is_file()
        assert (g_sw / "config/sodium-options.json").read_text().strip() == '{"quality": "fancy"}'

        # ------------------------------------------------------------------
        # 12. Extends (potato extends lite) + cycle rejection + variant removal
        # ------------------------------------------------------------------
        print("[12] Extends inheritance, cycle detection, and variant removal...")
        g_pot = tmp / "game_potato"
        assert "0 failed" in sync_client(potato_url, g_pot, pinned_root).stdout
        assert not (g_pot / "mods/iris-1.8.1.jar").exists()
        assert not (g_pot / "mods/entity_model_features-2.4.jar").exists()
        assert (g_pot / "config/sodium-options.json").read_text().strip() == '{"quality": "fast"}'

        # Cycle check
        cyc_dir = packs_src / "cycle-pack"
        cyc_dir.mkdir(parents=True)
        (cyc_dir / "mods").mkdir()
        make_mod_jar(cyc_dir / "mods/a.jar", "a")
        (cyc_dir / "pack.json").write_text(json.dumps({
            "name": "cycle-pack",
            "variants": {
                "a": {"extends": "b"},
                "b": {"extends": "a"},
            },
        }))
        rcyc = run([
            str(SRV), "publish", str(cyc_dir), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert rcyc.returncode != 0 and "cycle" in rcyc.stderr.lower(), rcyc.stderr
        assert not (data / "packs/cycle-pack").exists()

        # Remove potato variant -> 404
        pj = json.loads((pack1 / "pack.json").read_text())
        del pj["variants"]["potato"]
        (pack1 / "pack.json").write_text(json.dumps(pj, indent=2))
        run([
            str(SRV), "publish", str(pack1), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        st_pot, _, _ = http_status(potato_url)
        assert st_pot == 404, f"Removed variant should return 404, got {st_pot}"

        # ------------------------------------------------------------------
        # 13. Multiple packs + blob dedup + index.json preservation + unpublish
        # ------------------------------------------------------------------
        print("[13] Multiple packs, blob dedup, signed index.json, and unpublish...")
        pack2 = packs_src / "creative-1.21.1"
        (pack2 / "mods").mkdir(parents=True)
        shutil.copy2(pack1 / "mods/sodium-0.6.6.jar", pack2 / "mods/sodium-0.6.6.jar")
        make_mod_jar(pack2 / "mods/worldedit-7.3.jar", "worldedit", "client")
        (pack2 / "pack.json").write_text(json.dumps({
            "name": "creative-1.21.1", "minecraft": "1.21.1", "loader": "fabric 0.16.10",
            "include": ["mods"], "clean": ["mods"],
        }))
        blobs_before = set(os.listdir(data / "blobs"))
        run([
            str(SRV), "publish", str(pack2), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        blobs_after = set(os.listdir(data / "blobs"))
        # Only worldedit should be a new blob (sodium was deduplicated!)
        assert len(blobs_after - blobs_before) == 1
        # Verify signed index.json via Java client and check both packs are present
        run(["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR), "verify", "--index",
             "--server", base_url, str(data / "packs/index.json")])
        idx_env = json.loads((data / "packs/index.json").read_text())
        idx_inner = json.loads(base64.b64decode(idx_env["payload_b64"]))
        pack_names = sorted(p["name"] for p in idx_inner["packs"])
        assert pack_names == ["creative-1.21.1", "survival-1.21.1"], pack_names

        # Unpublish pack2
        run([
            str(SRV), "unpublish", "creative-1.21.1", "--data", str(data),
            "--key", str(key_a), "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert not (data / "packs/creative-1.21.1").exists()
        st_c, _, _ = http_status(f"{base_url}/packs/creative-1.21.1/full/manifest.json")
        assert st_c == 404

        # ------------------------------------------------------------------
        # 14. Validation warnings (not client-only, unused glob, JiJ deps)
        # ------------------------------------------------------------------
        print("[14] Validation warnings (not client-only, unused glob, deps & JiJ)...")
        warn_pack = packs_src / "warn-test"
        (warn_pack / "mods").mkdir(parents=True)
        make_mod_jar(warn_pack / "mods/servermod.jar", "servermod", "*")
        make_mod_jar(warn_pack / "mods/needs-jij.jar", "needs-jij", "client", depends=["bundled-lib", "missing-lib"])
        make_mod_jar(warn_pack / "mods/provider.jar", "provider", "client", jij=[("bundled.jar", "bundled-lib")])
        (warn_pack / "pack.json").write_text(json.dumps({
            "name": "warn-test",
            "variants": {
                "full": {},
                "lite": {"exclude": ["mods/servermod.jar", "mods/typo-nonexistent-*.jar"]},
            },
        }))
        rw = run([
            str(SRV), "publish", str(warn_pack), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a), "--dry-run",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "not client-only" in rw.stderr, rw.stderr
        assert "matches nothing" in rw.stderr, rw.stderr
        assert "depends on 'missing-lib'" in rw.stderr, rw.stderr
        assert "depends on 'bundled-lib'" not in rw.stderr, f"JiJ lib should NOT warn: {rw.stderr}"

        # ------------------------------------------------------------------
        # 15. Security tests: tampering, bit flips, scope, rollback, expiry, key rotation, baked keys
        # ------------------------------------------------------------------
        print("[15] Security tests (PQ tampering, scope, rollback, expiry, rotation, baked jar)...")
        mf_path = data / "packs/survival-1.21.1/full/manifest.json"
        orig_mf = mf_path.read_text()
        orig_env = json.loads(orig_mf)
        orig_payload = json.loads(base64.b64decode(orig_env["payload_b64"]))

        # 15a. Unsigned manifest rejected
        mf_path.write_text(json.dumps(orig_payload))
        r = sync_client(full_url, tmp / "sec_unsigned", pinned_root, check=False)
        assert r.returncode != 0 and "not signed" in (r.stdout + r.stderr).lower(), r.stdout + r.stderr

        # 15b. Flipped ML-DSA-87 bit (Ed25519 still valid!) rejected
        bad_ml = json.loads(orig_mf)
        ml_b = bytearray(base64.b64decode(bad_ml["signatures"][0]["ml_dsa_87"]))
        ml_b[42] ^= 0x01
        bad_ml["signatures"][0]["ml_dsa_87"] = base64.b64encode(bytes(ml_b)).decode()
        mf_path.write_text(json.dumps(bad_ml))
        r = sync_client(full_url, tmp / "sec_bad_ml", pinned_root, check=False)
        assert r.returncode != 0 and "ml-dsa-87=false" in (r.stdout + r.stderr), r.stdout + r.stderr

        # 15c. Flipped Ed25519 bit (ML-DSA-87 still valid!) rejected
        bad_ed = json.loads(orig_mf)
        ed_b = bytearray(base64.b64decode(bad_ed["signatures"][0]["ed25519"]))
        ed_b[3] ^= 0x80
        bad_ed["signatures"][0]["ed25519"] = base64.b64encode(bytes(ed_b)).decode()
        mf_path.write_text(json.dumps(bad_ed))
        r = sync_client(full_url, tmp / "sec_bad_ed", pinned_root, check=False)
        assert r.returncode != 0 and "ed25519=false" in (r.stdout + r.stderr), r.stdout + r.stderr

        # 15d. Wrong context (index.json copied to manifest.json) rejected
        mf_path.write_text((data / "packs/index.json").read_text())
        r = sync_client(full_url, tmp / "sec_ctx", pinned_root, check=False)
        assert r.returncode != 0 and "signature verification failed" in (r.stdout + r.stderr).lower(), r.stdout + r.stderr

        # 15e. Scope mismatch (validly signed `lite` manifest served at `full` URL) rejected
        mf_path.write_text((data / "packs/survival-1.21.1/lite/manifest.json").read_text())
        r = sync_client(full_url, tmp / "sec_scope", pinned_root, check=False)
        assert r.returncode != 0 and "scope mismatch" in (r.stdout + r.stderr).lower(), r.stdout + r.stderr

        # Restore original manifest
        mf_path.write_text(orig_mf)

        # 15f. Anti-rollback: sync at current rev, then bump rev and sync, then serve older validly signed rev -> rejected!
        g_rb = tmp / "game_rollback"
        assert "0 failed" in sync_client(full_url, g_rb, pinned_root).stdout
        saved_old_mf = mf_path.read_text()
        run([
            str(SRV), "resign", "--data", str(data),
            "--key", str(key_a), "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "0 failed" in sync_client(full_url, g_rb, pinned_root).stdout
        # Now replay the validly signed older revision
        mf_path.write_text(saved_old_mf)
        r_rb = sync_client(full_url, g_rb, pinned_root, check=False)
        assert r_rb.returncode != 0 and "rollback detected" in (r_rb.stdout + r_rb.stderr).lower(), r_rb.stdout + r_rb.stderr
        # Restore latest by re-signing
        run([
            str(SRV), "resign", "--data", str(data),
            "--key", str(key_a), "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])

        # 15g. Expiry test: publish with expires_days=0 (wait 2s so now > expires)
        exp_pack = packs_src / "exp-pack"
        (exp_pack / "mods").mkdir(parents=True)
        make_mod_jar(exp_pack / "mods/e.jar", "expmod", "client")
        (exp_pack / "pack.json").write_text(json.dumps({
            "name": "exp-pack", "expires_days": 0,
        }))
        run([
            str(SRV), "publish", str(exp_pack), "--data", str(data),
            "--base-url", base_url, "--key", str(key_a),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        time.sleep(2)
        r_exp = sync_client(f"{base_url}/packs/exp-pack/full/manifest.json", tmp / "game_exp", pinned_root, check=False)
        assert r_exp.returncode != 0 and "expired" in (r_exp.stdout + r_exp.stderr).lower(), r_exp.stdout + r_exp.stderr

        # Refresh expiry via resign --expires-days 30 -> now succeeds!
        run([
            str(SRV), "resign", "--data", str(data),
            "--key", str(key_a), "--expires-days", "30",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "0 failed" in sync_client(f"{base_url}/packs/exp-pack/full/manifest.json", tmp / "game_exp", pinned_root).stdout

        # 15h. Dynamic key rotation via /client/keys.json (dual-sign Key A + Key B -> revoke Key A)
        key_b = tmp / "key_b.enc"
        pub_b = tmp / "pub_b.json"
        run([str(SRV), "keygen", "--out", str(key_b), "--pub-out", str(pub_b),
             "--label", "rotated", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        # Authorize both Key A and Key B in keys.json rev 2, dual-sign manifests
        write_keyset_rev(tmp, data, base_url, root_sk, [pub_a, pub_b], rev=2)
        run([
            str(SRV), "resign", "--data", str(data),
            "--key", str(key_a), "--extra-key", str(key_b),
            "--root-keys", str(pinned_root), "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "0 failed" in sync_client(full_url, tmp / "rot_dual", pinned_root).stdout
        # Revoke Key A in keys.json rev 3 (Key B only) -> Key B manifests succeed, Key A-only manifest is rejected!
        write_keyset_rev(tmp, data, base_url, root_sk, [pub_b], rev=3)
        run([
            str(SRV), "resign", "--data", str(data),
            "--key", str(key_b),
            "--root-keys", str(pinned_root), "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "0 failed" in sync_client(full_url, tmp / "rot_b2", pinned_root).stdout
        # Verify Key A (now revoked from keys.json) is rejected by client if a manifest is signed only by Key A
        mf_path = data / "packs/survival-1.21.1/full/manifest.json"
        orig_mf = mf_path.read_text()
        run([
            str(SRV), "resign", "--data", str(data),
            "--key", str(key_a), "--extra-key", str(key_b),
            "--root-keys", str(pinned_root), "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        mf_only_a = json.loads(mf_path.read_text())
        kid_a = json.loads(pub_a.read_text())["keys"][0]["key_id"]
        mf_only_a["signatures"] = [sig for sig in mf_only_a["signatures"] if sig["key_id"] == kid_a]
        mf_path.write_text(json.dumps(mf_only_a))
        r_old_key = sync_client(full_url, tmp / "rot_a_fail", pinned_root, check=False)
        mf_path.write_text(orig_mf)
        run([
            str(SRV), "resign", "--data", str(data),
            "--key", str(key_b),
            "--root-keys", str(pinned_root), "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert r_old_key.returncode != 0 and "signature verification failed" in (r_old_key.stdout + r_old_key.stderr).lower(), \
            r_old_key.stdout + r_old_key.stderr

        # 15i. Baked-in Root trust anchor via ./build.sh <cfg-dir> (no -Dpacksync.root needed!)
        cfg_dir = tmp / "baked-cfg"
        cfg_dir.mkdir()
        shutil.copy2(pinned_root, cfg_dir / "packsync-root.json")
        run([str(REPO / "build.sh"), str(cfg_dir)], cwd=REPO)
        baked_jar = tmp / "packsync-baked.jar"
        shutil.copy2(JAR, baked_jar)
        # Rebuild clean jar without test keys baked in afterwards
        run([str(REPO / "build.sh"), "--allow-no-keys"], cwd=REPO)
        r_baked = sync_client(full_url, tmp / "game_baked", root=None, jar=baked_jar)
        assert "0 failed" in r_baked.stdout, r_baked.stdout

        # ------------------------------------------------------------------
        # 16. GC grace period enforcement
        # ------------------------------------------------------------------
        print("[16] GC grace period tracking...")
        r_gc_short = run([str(SRV), "gc", "--data", str(data), "--grace-secs", "60"], check=False)
        assert r_gc_short.returncode != 0 and "3600" in r_gc_short.stderr
        # First GC run marks unreferenced blobs (old sodium-0.6.5, lithium, worldedit) without deleting
        r_gc1 = run([str(SRV), "gc", "--data", str(data), "--grace-secs", "3600"])
        assert "deleted 0 blob(s)" in r_gc1.stdout, r_gc1.stdout
        gc_state_path = data / ".gc-state.json"
        gc_state = json.loads(gc_state_path.read_text())
        assert len(gc_state["first_unreferenced_at"]) >= 2
        # Backdate timestamps by 2 hours and run GC -> deletes unreferenced blobs while verify still passes!
        for k in list(gc_state["first_unreferenced_at"]):
            gc_state["first_unreferenced_at"][k] = "2020-01-01T00:00:00+00:00"
        gc_state_path.write_text(json.dumps(gc_state))
        r_gc2 = run([str(SRV), "gc", "--data", str(data), "--grace-secs", "3600"])
        assert "deleted 0 blob(s)" not in r_gc2.stdout, r_gc2.stdout
        run([str(SRV), "verify", "--data", str(data), "--root-keys", str(pinned_root), "--insecure-dev"])

        # ------------------------------------------------------------------
        # 17. Signed /packs/index.json verification (valid + tampered rejection via dynamic /client/keys.json)
        # ------------------------------------------------------------------
        print("[17] Signed index verification (valid + tampered rejection)...")
        run(["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR), "verify", "--index",
             "--server", base_url, str(data / "packs/index.json")])
        # Tamper index.json -> client verify must reject!
        idx_path = data / "packs/index.json"
        orig_idx = idx_path.read_text()
        bad_idx = json.loads(orig_idx)
        sig_ml = bytearray(base64.b64decode(bad_idx["signatures"][0]["ml_dsa_87"]))
        sig_ml[0] ^= 0xFF
        bad_idx["signatures"][0]["ml_dsa_87"] = base64.b64encode(bytes(sig_ml)).decode()
        idx_path.write_text(json.dumps(bad_idx))
        r_idx_bad = run(["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR), "verify", "--index",
                         "--server", base_url, str(idx_path)], check=False)
        idx_path.write_text(orig_idx)
        assert r_idx_bad.returncode != 0 and "SECURITY CHECK FAILED" in (r_idx_bad.stdout + r_idx_bad.stderr), r_idx_bad.stdout + r_idx_bad.stderr

        # ------------------------------------------------------------------
        # 18. Per-variant disable_excluded_mods & client user-choice preservation
        # ------------------------------------------------------------------
        print("[18] Per-variant disable_excluded_mods & user-choice preservation...")
        opt_src = tmp / "opt-pack"
        (opt_src / "mods").mkdir(parents=True)
        (opt_src / "config").mkdir(parents=True)
        make_mod_jar(opt_src / "mods/core-1.0.0.jar", "core", "*")
        make_mod_jar(opt_src / "mods/iris-1.8.0.jar", "iris", "client")
        make_mod_jar(opt_src / "mods/distanthorizons-2.3.0.jar", "distanthorizons", "client")
        make_mod_jar(opt_src / "mods/emf-2.0.0.jar", "emf", "client")
        (opt_src / "config/keep.json").write_text('{"keep":true}\n')
        (opt_src / "config/drop-me.json").write_text('{"drop":true}\n')

        def write_opt_pack_json(lite_excludes):
            (opt_src / "pack.json").write_text(json.dumps({
                "name": "optional-pack",
                "minecraft": "1.21.1",
                "loader": "fabric 0.16.10",
                "include": ["mods", "config"],
                "clean": ["mods"],
                "variants": {
                    "full": {},
                    "lite": {
                        "exclude": lite_excludes,
                        "disable_excluded_mods": True,
                    },
                },
            }, indent=2))

        def publish_opt():
            run([
                str(SRV), "publish", str(opt_src),
                "--data", str(data),
                "--base-url", base_url,
                "--key", str(key_b),
                "--root-keys", str(pinned_root),
                "--insecure-dev",
                "--passphrase-env", "PACKSYNC_TEST_PASS",
            ])

        write_opt_pack_json(["mods/iris-*.jar", "mods/distanthorizons-*.jar", "config/drop-me.json"])
        publish_opt()

        opt_lite_url = f"{base_url}/packs/optional-pack/lite/manifest.json"
        opt_game = tmp / "game_opt_lite"

        # 18a. Fresh sync installs excluded mods as .jar.disabled and omits non-mod excluded files
        r18a = sync_client(opt_lite_url, opt_game, pinned_root)
        assert "0 failed" in r18a.stdout, r18a.stdout
        assert (opt_game / "mods/core-1.0.0.jar").is_file()
        assert (opt_game / "mods/emf-2.0.0.jar").is_file()
        assert (opt_game / "mods/iris-1.8.0.jar.disabled").is_file()
        assert not (opt_game / "mods/iris-1.8.0.jar").exists()
        assert (opt_game / "mods/distanthorizons-2.3.0.jar.disabled").is_file()
        assert not (opt_game / "mods/distanthorizons-2.3.0.jar").exists()
        assert (opt_game / "config/keep.json").is_file()
        assert not (opt_game / "config/drop-me.json").exists()
        assert not (opt_game / "config/drop-me.json.disabled").exists()

        # 18b. User enables iris (rename .jar.disabled -> .jar); clean:["mods"] keeps iris but deletes unauthorized jar
        (opt_game / "mods/iris-1.8.0.jar.disabled").rename(opt_game / "mods/iris-1.8.0.jar")
        (opt_game / "mods/unauthorized-cheat.jar").write_bytes(b"cheat")
        r18b = sync_client(opt_lite_url, opt_game, pinned_root)
        assert "0 failed" in r18b.stdout, r18b.stdout
        assert (opt_game / "mods/iris-1.8.0.jar").is_file(), "user-enabled optional mod must stay enabled!"
        assert not (opt_game / "mods/iris-1.8.0.jar.disabled").exists(), "must not re-create .disabled duplicate!"
        assert (opt_game / "mods/distanthorizons-2.3.0.jar.disabled").is_file()
        assert not (opt_game / "mods/unauthorized-cheat.jar").exists(), "clean must still delete unlisted jars!"

        # 18c. Mod updates: iris-1.8.0 -> iris-1.9.0 (versioned filename) stays enabled; DH in-place update stays disabled
        (opt_src / "mods/iris-1.8.0.jar").unlink()
        make_mod_jar(opt_src / "mods/iris-1.9.0.jar", "iris", "client", extra_content="v1.9")
        make_mod_jar(opt_src / "mods/distanthorizons-2.3.0.jar", "distanthorizons", "client", extra_content="v2.3-hotfix")
        dh_new_sha = sha256(opt_src / "mods/distanthorizons-2.3.0.jar")
        publish_opt()
        r18c = sync_client(opt_lite_url, opt_game, pinned_root)
        assert "0 failed" in r18c.stdout, r18c.stdout
        assert not (opt_game / "mods/iris-1.8.0.jar").exists(), "old iris version must be removed!"
        assert (opt_game / "mods/iris-1.9.0.jar").is_file(), "updated optional mod must inherit user's enabled choice!"
        assert not (opt_game / "mods/iris-1.9.0.jar.disabled").exists()
        assert (opt_game / "mods/distanthorizons-2.3.0.jar.disabled").is_file()
        assert sha256(opt_game / "mods/distanthorizons-2.3.0.jar.disabled") == dh_new_sha
        assert not (opt_game / "mods/distanthorizons-2.3.0.jar").exists()

        # 18d. User disables iris again -> stays disabled
        (opt_game / "mods/iris-1.9.0.jar").rename(opt_game / "mods/iris-1.9.0.jar.disabled")
        r18d = sync_client(opt_lite_url, opt_game, pinned_root)
        assert "0 failed" in r18d.stdout, r18d.stdout
        assert (opt_game / "mods/iris-1.9.0.jar.disabled").is_file()
        assert not (opt_game / "mods/iris-1.9.0.jar").exists()

        # 18e. Admin promotes iris to enabled-by-default & demotes emf to disabled-by-default
        write_opt_pack_json(["mods/distanthorizons-*.jar", "mods/emf-*.jar", "config/drop-me.json"])
        publish_opt()
        r18e = sync_client(opt_lite_url, opt_game, pinned_root)
        assert "0 failed" in r18e.stdout, r18e.stdout
        assert (opt_game / "mods/iris-1.9.0.jar").is_file(), "promoted mod must become enabled!"
        assert not (opt_game / "mods/iris-1.9.0.jar.disabled").exists()
        assert (opt_game / "mods/emf-2.0.0.jar.disabled").is_file(), "newly excluded mod must become disabled!"
        assert not (opt_game / "mods/emf-2.0.0.jar").exists()

        # 18f. User enables emf, then admin deletes emf from pack -> removed cleanly
        (opt_game / "mods/emf-2.0.0.jar.disabled").rename(opt_game / "mods/emf-2.0.0.jar")
        (opt_src / "mods/emf-2.0.0.jar").unlink()
        write_opt_pack_json(["mods/distanthorizons-*.jar", "config/drop-me.json"])
        publish_opt()
        r18f = sync_client(opt_lite_url, opt_game, pinned_root)
        assert "0 failed" in r18f.stdout, r18f.stdout
        assert not (opt_game / "mods/emf-2.0.0.jar").exists()
        assert not (opt_game / "mods/emf-2.0.0.jar.disabled").exists()

        # 18g. Symlink on enabled sibling of a disabled mod must fail closed
        outside_file = tmp / "outside_secret.jar"
        outside_file.write_bytes(b"secret")
        os.symlink(outside_file, opt_game / "mods/distanthorizons-2.3.0.jar")
        r18g = sync_client(opt_lite_url, opt_game, pinned_root, check=False)
        (opt_game / "mods/distanthorizons-2.3.0.jar").unlink()
        assert r18g.returncode != 0 and "SECURITY CHECK FAILED" in (r18g.stdout + r18g.stderr), r18g.stdout + r18g.stderr

        print("\nALL 18 ACCEPTANCE & SECURITY TEST SUITES PASSED!")
    finally:
        if srv_proc is not None:
            srv_proc.terminate()
            try:
                srv_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv_proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
