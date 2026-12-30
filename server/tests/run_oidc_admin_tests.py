#!/usr/bin/env python3
"""End-to-end OIDC + Admin UI + multi-maintainer offline-signed publishing tests."""
import base64
import hashlib
import io
import http.cookiejar
import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SRV = REPO / "server" / "target" / "release" / "packsync-srv"
JAR = REPO / "packsync.jar"
PASS = "oidc-test-pass-9876"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


KNOWN_REVS_PATH = None
TRUST_CACHE_PATH = None
XDG_CACHE_PATH = None


def run(cmd, env=None, check=True):
    e = os.environ.copy()
    e["PACKSYNC_TEST_PASS"] = PASS
    if KNOWN_REVS_PATH is not None and "PACKSYNC_KNOWN_REVISIONS" not in e:
        e["PACKSYNC_KNOWN_REVISIONS"] = str(KNOWN_REVS_PATH)
    if TRUST_CACHE_PATH is not None and "PACKSYNC_TRUST_CACHE" not in e:
        e["PACKSYNC_TRUST_CACHE"] = str(TRUST_CACHE_PATH)
    if XDG_CACHE_PATH is not None:
        e["XDG_CACHE_HOME"] = str(XDG_CACHE_PATH)
    if env:
        e.update(env)
    r = subprocess.run(cmd, capture_output=True, text=True, env=e)
    if check and r.returncode != 0:
        raise AssertionError(f"Failed ({r.returncode}): {cmd}\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r


def generate_rsa_jwk_and_pem(tmpdir: Path):
    """Generates a real RSA-2048 keypair via OpenSSL and extracts JWK (n, e) for RS256 signing."""
    pem = tmpdir / "idp_rsa.pem"
    run(["openssl", "genrsa", "-out", str(pem), "2048"])
    txt = run(["openssl", "rsa", "-in", str(pem), "-noout", "-text"]).stdout
    # Extract modulus hex via openssl rsa -modulus
    mod_out = run(["openssl", "rsa", "-in", str(pem), "-noout", "-modulus"]).stdout.strip()
    mod_hex = mod_out.split("=", 1)[1]
    n_bytes = bytes.fromhex(mod_hex)
    e_bytes = (65537).to_bytes(3, "big")
    jwk = {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": "test-rsa-key-1",
        "n": b64url(n_bytes),
        "e": b64url(e_bytes),
    }
    return pem, jwk


def sign_rs256_jwt(pem: Path, kid: str, claims: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing_input = f"{b64url(json.dumps(header).encode())}.{b64url(json.dumps(claims).encode())}"
    p = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(pem)],
        input=signing_input.encode("ascii"),
        capture_output=True,
        check=True,
    )
    return f"{signing_input}.{b64url(p.stdout)}"


class MockAuthentikIdP:
    def __init__(self, tmpdir: Path):
        self.port = free_port()
        self.issuer = f"http://127.0.0.1:{self.port}/application/o/packsync/"
        self.pem, self.jwk = generate_rsa_jwk_and_pem(tmpdir)
        self.codes = {}
        self.token_calls = 0
        self.next_user = {"sub": "alice-sub", "preferred_username": "alice", "email": "alice@example.com", "groups": ["packsync-maintainers"]}
        self.put_groups_in_userinfo_only = False

        idp = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def send_json(self, obj, code=200):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                if u.path == "/application/o/packsync/.well-known/openid-configuration":
                    base = f"http://127.0.0.1:{idp.port}"
                    return self.send_json({
                        "issuer": idp.issuer,
                        "authorization_endpoint": f"{base}/application/o/authorize/",
                        "token_endpoint": f"{base}/application/o/token/",
                        "userinfo_endpoint": f"{base}/application/o/userinfo/",
                        "jwks_uri": f"{base}/application/o/packsync/jwks/",
                    })
                if u.path == "/application/o/packsync/jwks/":
                    return self.send_json({"keys": [idp.jwk]})
                if u.path == "/application/o/authorize/":
                    q = urllib.parse.parse_qs(u.query)
                    code = f"code-{len(idp.codes)+1}"
                    idp.codes[code] = {
                        "nonce": q["nonce"][0],
                        "challenge": q["code_challenge"][0],
                        "client_id": q["client_id"][0],
                        "user": dict(idp.next_user),
                    }
                    redir = f"{q['redirect_uri'][0]}?code={code}&state={urllib.parse.quote(q['state'][0])}"
                    self.send_response(302)
                    self.send_header("Location", redir)
                    self.end_headers()
                    return
                if u.path == "/application/o/userinfo/":
                    auth = self.headers.get("Authorization", "")
                    tok = auth.replace("Bearer ", "").strip()
                    info = idp.codes.get(tok, {}).get("user", {})
                    return self.send_json(info)
                self.send_error(404)

            def do_POST(self):
                if self.path == "/application/o/token/":
                    n = int(self.headers.get("Content-Length", "0"))
                    body = urllib.parse.parse_qs(self.rfile.read(n).decode())
                    idp.token_calls += 1
                    code = body["code"][0]
                    verifier = body["code_verifier"][0]
                    if code not in idp.codes:
                        return self.send_json({"error": "invalid_grant"}, code=400)
                    rec = idp.codes[code]
                    # Verify PKCE S256
                    calc = b64url(hashlib.sha256(verifier.encode()).digest())
                    assert calc == rec["challenge"], f"PKCE mismatch: {calc} != {rec['challenge']}"
                    now = int(time.time())
                    claims = {
                        "iss": idp.issuer,
                        "aud": rec["client_id"],
                        "sub": rec["user"]["sub"],
                        "preferred_username": rec["user"]["preferred_username"],
                        "email": rec["user"]["email"],
                        "nonce": rec["nonce"],
                        "iat": now,
                        "exp": now + 300,
                    }
                    if not idp.put_groups_in_userinfo_only:
                        claims["groups"] = rec["user"]["groups"]
                    id_token = sign_rs256_jwt(idp.pem, idp.jwk["kid"], claims)
                    return self.send_json({
                        "access_token": code,
                        "token_type": "Bearer",
                        "id_token": id_token,
                    })
                self.send_error(404)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.port), H)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def make_opener():
    cj = http.cookiejar.CookieJar()
    return cj, urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj), NoRedirect())


def req_raw(opener, url, method="GET", data=None, headers=None):
    r = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with opener.open(r, timeout=15) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def oidc_login(opener, server_url: str):
    """Performs full /auth/login -> MockAuthentik -> /auth/callback flow."""
    st, hdrs, _ = req_raw(opener, f"{server_url}/auth/login")
    assert st in (302, 307), f"Expected redirect from /auth/login, got {st}"
    st2, hdrs2, _ = req_raw(opener, hdrs["location"])
    assert st2 in (302, 307), f"Expected redirect from IdP authorize, got {st2}"
    st3, hdrs3, body3 = req_raw(opener, hdrs2["location"])
    return st3, hdrs3, body3


def start_server(
    data: Path,
    port: int,
    root_keys: Path | None,
    idp: MockAuthentikIdP,
    key_bindings: str | None = None,
    extra_args: list[str] | None = None,
):
    cmd = [
        str(SRV), "serve",
        "--data", str(data),
        "--listen", f"127.0.0.1:{port}",
        "--public-url", f"http://127.0.0.1:{port}",
        "--oidc-issuer", idp.issuer,
        "--oidc-client-id", "packsync-test-client",
        "--oidc-client-secret", "super-secret-oidc",
        "--oidc-required-group", "packsync-maintainers",
        "--session-secret", "test-session-secret-0123456789abcdef",
        "--insecure-dev",
    ]
    if root_keys is not None:
        cmd += ["--root-keys", str(root_keys)]
    if key_bindings:
        cmd += ["--key-bindings", key_bindings]
    if extra_args:
        cmd += extra_args
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    for _ in range(60):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/admin/me", timeout=2):
                break
        except urllib.error.HTTPError as e:
            if e.code == 401:
                break
        except Exception:
            time.sleep(0.05)
    else:
        raise AssertionError(f"Server failed to start:\n{proc.stderr.read()}")
    return proc


def main():
    global KNOWN_REVS_PATH, TRUST_CACHE_PATH, XDG_CACHE_PATH
    tmp = Path(tempfile.mkdtemp(prefix="packsync-oidc-"))
    KNOWN_REVS_PATH = tmp / "known-revisions.json"
    TRUST_CACHE_PATH = tmp / "trust-cache-main"
    XDG_CACHE_PATH = tmp / "xdg-cache"
    idp = MockAuthentikIdP(tmp)
    srv = None
    try:
        # 1. Generate cold Root key + TWO separate maintainer operational keys (Alice + Bob) and initialize TUF-lite trust
        print("[1] Generating offline Root + operational keys for Alice and Bob (TUF-lite)...")
        root_sk = tmp / "main-root.key"
        root_pk = tmp / "main-root.pub.json"
        key_alice = tmp / "alice.key"
        pub_alice = tmp / "alice.pub.json"
        key_bob = tmp / "bob.key"
        pub_bob = tmp / "bob.pub.json"
        run([str(SRV), "keygen", "--out", str(root_sk), "--pub-out", str(root_pk),
             "--label", "main-root", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        run([str(SRV), "keygen", "--out", str(key_alice), "--pub-out", str(pub_alice),
             "--label", "alice", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        run([str(SRV), "keygen", "--out", str(key_bob), "--pub-out", str(pub_bob),
             "--label", "bob", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        alice_kid = json.loads(pub_alice.read_text())["keys"][0]["key_id"]
        bob_kid = json.loads(pub_bob.read_text())["keys"][0]["key_id"]
        assert alice_kid != bob_kid

        data = tmp / "data"
        port = free_port()
        base = f"http://127.0.0.1:{port}"
        pinned_root = tmp / "packsync-root.json"
        root_prop = tmp / "main-root-v1.psproposal"
        run([
            str(SRV), "root", "init",
            "--origin", base, "--threshold", "1",
            "--pub-key", str(root_pk), "--key", str(root_sk),
            "-o", str(root_prop), "--raw-out", str(pinned_root),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        (data / "client" / "root").mkdir(parents=True, exist_ok=True)
        shutil.copy2(pinned_root, data / "client" / "root" / "1.json")
        ks_prop = tmp / "main-keys-rev1.psproposal"
        run([
            str(SRV), "keyset", "propose",
            "--origin", base, "--revision", "1",
            "--add", str(pub_alice), "--add", str(pub_bob),
            "--roles", "client,pack,index",
            "--client-threshold", "1", "--pack-threshold", "1", "--index-threshold", "1",
            "--key", str(root_sk), "-o", str(ks_prop),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        (data / "client" / "keys.json").write_text(json.dumps(json.loads(ks_prop.read_text())["envelope"], indent=2))

        pub_bundle = pinned_root  # alias for pinned Root trust anchor
        srv = start_server(data, port, pinned_root, idp)

        # 2. Unauthenticated access checks
        print("[2] Checking unauthenticated /admin redirect & /api/admin 401...")
        _, op_anon = make_opener()
        st, hdrs, _ = req_raw(op_anon, f"{base}/admin")
        assert st in (302, 307) and hdrs["location"] == "/auth/login", (st, hdrs)
        st, _, _ = req_raw(op_anon, f"{base}/api/admin/status")
        assert st == 401

        # 3. Non-member Eve rejected with 403
        print("[3] Checking Authentik group enforcement (Eve rejected with 403)...")
        idp.next_user = {"sub": "eve-sub", "preferred_username": "eve", "email": "eve@example.com", "groups": ["players"]}
        _, op_eve = make_opener()
        st, _, body = oidc_login(op_eve, base)
        assert st == 403 and b"not authorized" in body and b"packsync-maintainers" not in body, (st, body)

        # 4. Alice logs in (testing userinfo groups fallback too!)
        print("[4] Alice OIDC + PKCE login (with userinfo groups fallback) + CSRF check...")
        idp.put_groups_in_userinfo_only = True
        idp.next_user = {"sub": "alice-sub", "preferred_username": "alice", "email": "alice@example.com", "groups": ["packsync-maintainers"]}
        _, op_alice = make_opener()
        st, hdrs, _ = oidc_login(op_alice, base)
        assert st in (302, 307) and hdrs["location"] == "/admin", (st, hdrs)
        st, _, html = req_raw(op_alice, f"{base}/admin")
        assert st == 200 and b"Ed25519 + ML-DSA-87" in html

        st, _, me_b = req_raw(op_alice, f"{base}/api/admin/me")
        assert st == 200
        me = json.loads(me_b)
        assert me["user"] == "alice"
        csrf_alice = me["csrf_token"]

        # Missing CSRF on POST must be 403
        st, _, _ = req_raw(op_alice, f"{base}/api/admin/verify", method="POST")
        assert st == 403, f"Expected 403 without CSRF token, got {st}"
        # With CSRF succeeds
        st, _, vb = req_raw(op_alice, f"{base}/api/admin/verify", method="POST", headers={"X-CSRF-Token": csrf_alice})
        assert st == 200 and json.loads(vb)["ok"] is True

        # 5. Alice creates offline-signed release.psbundle and uploads via UI preview -> apply
        print("[5] Alice builds offline .psbundle -> UI preview -> UI apply -> Java client sync...")
        packs_src = tmp / "packs-src"
        run([str(SRV), "example", str(packs_src)])
        pack1 = packs_src / "survival-1.21.1"
        bundle1 = tmp / "release1.psbundle"
        run([
            str(SRV), "bundle", str(pack1),
            "--base-url", base, "--server", base,
            "--key", str(key_alice), "--out", str(bundle1),
            "--client-jar", str(JAR),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])

        # Preview via API
        st, _, pb = req_raw(
            op_alice, f"{base}/api/admin/bundle/preview", method="POST",
            data=bundle1.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_alice},
        )
        assert st == 200, (st, pb)
        prev = json.loads(pb)
        assert prev["index_signer_key_id"] == alice_kid
        assert prev["index_signer_label"] == "alice"
        assert prev["index_new_revision"] == 1
        assert prev["new_blobs"] == 9
        assert not (data / "packs/index.json").exists(), "Preview must not write to disk!"

        # Apply via API
        st, _, ab = req_raw(
            op_alice, f"{base}/api/admin/bundle/apply", method="POST",
            data=bundle1.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_alice},
        )
        assert st == 200, (st, ab)
        assert (data / "packs/index.json").is_file()
        assert (data / "packsync-installer.jar").is_file()

        # Replaying the exact same bundle1 must fail (non-monotonic revision!)
        st, _, rb = req_raw(
            op_alice, f"{base}/api/admin/bundle/apply", method="POST",
            data=bundle1.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_alice},
        )
        assert st == 400 and b"non-monotonic" in rb, (st, rb)

        # Real Java packsync.jar syncs Alice's release!
        g = tmp / "game"
        rs = run(["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR),
                  "sync", f"{base}/packs/survival-1.21.1/full/manifest.json", str(g)])
        assert "0 failed" in rs.stdout

        # 6. Tampered bundle rejected by server
        print("[6] Verifying server rejects tampered .psbundle (bad ML-DSA signature)...")
        fresh_b2 = tmp / "fresh2.psbundle"
        run([
            str(SRV), "bundle", str(pack1),
            "--base-url", base, "--server", base,
            "--key", str(key_alice), "--out", str(fresh_b2),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        bad_bundle = tmp / "bad.psbundle"
        with zipfile.ZipFile(fresh_b2) as zin, zipfile.ZipFile(bad_bundle, "w") as zout:
            for item in zin.infolist():
                d = zin.read(item.filename)
                if item.filename == "packs/survival-1.21.1/full/manifest.json":
                    env = json.loads(d)
                    ml = bytearray(base64.b64decode(env["signatures"][0]["ml_dsa_87"]))
                    ml[5] ^= 0xFF
                    env["signatures"][0]["ml_dsa_87"] = base64.b64encode(bytes(ml)).decode()
                    d = json.dumps(env).encode()
                zout.writestr(item, d)
        st, _, errb = req_raw(
            op_alice, f"{base}/api/admin/bundle/preview", method="POST",
            data=bad_bundle.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_alice},
        )
        assert st == 400 and b"INVALID" in errb, (st, errb)

        # 7. Bob logs in via OIDC, mints a short-lived CLI token, and runs `packsync-srv push` with BOB's key!
        print("[7] Bob mints CLI token and pushes an update signed with Bob's separate key...")
        idp.put_groups_in_userinfo_only = False
        idp.next_user = {"sub": "bob-sub", "preferred_username": "bob", "email": "bob@example.com", "groups": ["packsync-maintainers"]}
        cj_bob, op_bob = make_opener()
        st, hdrs, _ = oidc_login(op_bob, base)
        assert st in (302, 307) and hdrs["location"] == "/admin"
        st, _, me_bob_b = req_raw(op_bob, f"{base}/api/admin/me")
        csrf_bob = json.loads(me_bob_b)["csrf_token"]

        st, _, tok_b = req_raw(
            op_bob, f"{base}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "bob-laptop", "ttl_mins": 15}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, tok_b)
        tok_resp = json.loads(tok_b)
        bob_token = tok_resp["token"]
        bob_tok_id = tok_resp["info"]["id"]
        assert bob_token.startswith("pst_")

        # Restart server BEFORE push to prove SQLite-persisted CLI tokens survive restarts!
        srv.terminate()
        srv.wait(timeout=5)
        srv = start_server(data, port, pub_bundle, idp)
        assert (data / ".packsync.db").is_file(), "SQLite token DB missing"

        # Bob updates sodium-options.json: pushing WITHOUT --root-keys or initialized trust cache MUST fail closed!
        (pack1 / "config/sodium-options.json").write_text('{"quality": "ultra"}\n')
        rpush_nopub = run(
            [str(SRV), "push", str(pack1), "--server", base, "--key", str(key_bob),
             "--token-env", "BOB_TOK", "--passphrase-env", "PACKSYNC_TEST_PASS"],
            env={"BOB_TOK": bob_token}, check=False,
        )
        assert rpush_nopub.returncode != 0 and ("trust init" in rpush_nopub.stderr or "root-keys" in rpush_nopub.stderr), rpush_nopub.stderr

        # With --root-keys packsync-root.json, Bob verifies Alice's remote index via /client/keys.json and pushes cleanly!
        rpush = run(
            [str(SRV), "push", str(pack1), "--server", base, "--key", str(key_bob),
             "--root-keys", str(pinned_root),
             "--token-env", "BOB_TOK", "--passphrase-env", "PACKSYNC_TEST_PASS"],
            env={"BOB_TOK": bob_token},
        )
        assert "Uploading 1 missing blob(s) (8 already on server)" in rpush.stdout, rpush.stdout
        assert "PUSH OK" in rpush.stdout

        # Client seamlessly updates from Alice's rev 1 -> Bob's rev 2!
        rs2 = run(["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR),
                   "sync", f"{base}/packs/survival-1.21.1/full/manifest.json", str(g)])
        assert "1 downloaded" in rs2.stdout and "0 failed" in rs2.stdout, rs2.stdout
        assert (g / "config/sodium-options.json").read_text().strip() == '{"quality": "ultra"}'

        # Verify audit log recorded both Alice and Bob + their distinct key IDs AND security events
        st, _, aud_b = req_raw(op_bob, f"{base}/api/admin/audit")
        assert st == 200
        audit = json.loads(aud_b)
        pub_events = [e for e in audit if e["action"] in ("push-publish", "remote-publish")]
        assert len(pub_events) >= 2, pub_events
        assert pub_events[0]["user"] == "bob" and bob_kid in pub_events[0]["key_ids"]
        assert pub_events[1]["user"] == "alice" and alice_kid in pub_events[1]["key_ids"]
        actions_seen = {e["action"] for e in audit}
        for expected_act in ("auth-login", "auth-denied", "token-mint", "bundle-preview-rejected"):
            assert expected_act in actions_seen, f"missing audit action {expected_act} in {actions_seen}"

        # Revoke Bob's CLI token -> subsequent push must fail 401
        st, _, _ = req_raw(op_bob, f"{base}/api/admin/tokens/{bob_tok_id}", method="DELETE",
                           headers={"X-CSRF-Token": csrf_bob})
        assert st == 200
        r_revoked = run(
            [str(SRV), "push", str(pack1), "--server", base, "--key", str(key_bob),
             "--root-keys", str(pinned_root),
             "--token-env", "BOB_TOK", "--passphrase-env", "PACKSYNC_TEST_PASS"],
            env={"BOB_TOK": bob_token}, check=False,
        )
        assert r_revoked.returncode != 0 and "401" in r_revoked.stderr

        # 8. Optional User <-> Key bindings test
        print("[8] Testing optional user <-> key_id bindings...")
        srv.terminate()
        srv.wait(timeout=5)
        srv = start_server(data, port, pub_bundle, idp, key_bindings=f"alice={alice_kid},bob={bob_kid}")

        # Build a bundle signed with Bob's key
        bundle_bob = tmp / "bob_release.psbundle"
        run([
            str(SRV), "bundle", str(pack1),
            "--base-url", base, "--server", base,
            "--key", str(key_bob), "--out", str(bundle_bob),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        # Alice tries to upload Bob's bundle -> MUST be rejected!
        st, _, bind_err = req_raw(
            op_alice, f"{base}/api/admin/bundle/apply", method="POST",
            data=bundle_bob.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_alice},
        )
        assert st == 400 and b"bound to key" in bind_err, (st, bind_err)

        # Bob uploads Bob's bundle -> succeeds!
        st, _, ok_b = req_raw(
            op_bob, f"{base}/api/admin/bundle/apply", method="POST",
            data=bundle_bob.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, ok_b)

        # 9. Verify & GC via Admin API + offline-signed bundle-unpublish
        print("[9] Testing /api/admin/verify, /api/admin/gc, and offline-signed unpublish...")
        st, _, vr = req_raw(op_bob, f"{base}/api/admin/verify", method="POST", headers={"X-CSRF-Token": csrf_bob})
        assert st == 200 and json.loads(vr)["ok"] is True
        st, _, gcr = req_raw(
            op_bob, f"{base}/api/admin/gc", method="POST",
            data=json.dumps({"grace_secs": 3600, "dry_run": True}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200 and json.loads(gcr)["dry_run"] is True

        unpub_b = tmp / "unpub.psbundle"
        run([
            str(SRV), "bundle-unpublish", "survival-1.21.1",
            "--server", base, "--key", str(key_bob), "--out", str(unpub_b),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        st, _, ures = req_raw(
            op_bob, f"{base}/api/admin/bundle/apply", method="POST",
            data=unpub_b.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, ures)
        assert not (data / "packs/survival-1.21.1").exists()

        # 10. Pack Builder: custom upload -> save draft -> export .psunsigned -> `packsync-srv sign` -> apply -> Java sync
        print("[10] Pack Builder: upload custom files -> draft -> export .psunsigned -> local sign -> publish -> Java sync...")
        import io as _io
        jar_buf = _io.BytesIO()
        with zipfile.ZipFile(jar_buf, "w") as z:
            z.writestr("fabric.mod.json", json.dumps({"schemaVersion": 1, "id": "custommod", "version": "1.0.0", "environment": "client"}))
            z.writestr("custommod.txt", "built from web ui!\n")
        st, _, up1 = req_raw(
            op_bob, f"{base}/api/admin/drafts/upload?path=mods/custommod-1.0.jar", method="POST",
            data=jar_buf.getvalue(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, up1)
        df1 = json.loads(up1)
        assert df1["environment"] == "client" and df1["source"] == "blob"

        st, _, up2 = req_raw(
            op_bob, f"{base}/api/admin/drafts/upload?path=config/custom.json", method="POST",
            data=b'{"mode":"full"}\n',
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, up2)
        df2 = json.loads(up2)

        st, _, up3 = req_raw(
            op_bob, f"{base}/api/admin/drafts/upload?path=config/custom.json", method="POST",
            data=b'{"mode":"lite"}\n',
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, up3)
        df3 = json.loads(up3)

        # Draft blobs MUST NOT be publicly accessible at /files/<sha> before signed publish!
        for df in (df1, df2, df3):
            st_pub, _, _ = req_raw(op_anon, f"{base}/files/{df['sha256']}")
            assert st_pub == 404, f"Draft blob {df['sha256']} leaked publicly before publish (HTTP {st_pub})!"
            assert (data / "draft-blobs" / df["sha256"]).is_file()
            assert not (data / "blobs" / df["sha256"]).exists()

        draft_obj = {
            "name": "ui-built-1.21.1",
            "minecraft": "1.21.1",
            "loader": "fabric 0.16.10",
            "description": "Built in Pack Builder UI",
            "clean": ["mods"],
            "expires_days": None,
            "files": [df1, df2],
            "variants": {
                "full": {"extends": None, "exclude": [], "overlays": [], "clean": None},
                "lite": {"extends": None, "exclude": ["mods/custommod-1.0.jar"], "overlays": [df3], "clean": []},
            },
        }
        st, _, sv = req_raw(
            op_bob, f"{base}/api/admin/drafts/ui-built-1.21.1", method="PUT",
            data=json.dumps(draft_obj).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, sv)

        # GC while draft is active must NOT mark any of the active draft's blobs as unreferenced
        st_gc_d, _, gc_d_b = req_raw(
            op_bob, f"{base}/api/admin/gc", method="POST",
            data=json.dumps({"grace_secs": 3600, "dry_run": False}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob},
        )
        assert st_gc_d == 200, (st_gc_d, gc_d_b)
        gc_state_file = data / ".gc-state.json"
        if gc_state_file.is_file():
            gc_st = json.loads(gc_state_file.read_text())
            marked_drafts = gc_st.get("first_unreferenced_draft_blobs", {})
            for df in (df1, df2, df3):
                assert df["sha256"] not in marked_drafts, f"Active draft blob {df['sha256']} was marked by GC!"

        st, _, ex = req_raw(
            op_bob, f"{base}/api/admin/drafts/ui-built-1.21.1/export-unsigned", method="POST",
            headers={"X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, ex)
        exp = json.loads(ex)
        unsigned_path = tmp / exp["filename"]
        unsigned_path.write_text(json.dumps(exp["proposal"], indent=2))

        signed_out = tmp / "ui-signed.psbundle"
        # Auto-signing (--yes) without --server must fail closed unless --allow-index-changes is passed
        rsign_nosrv = run([
            str(SRV), "sign", str(unsigned_path),
            "--key", str(key_bob), "-o", str(signed_out),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert rsign_nosrv.returncode != 0 and "--server" in rsign_nosrv.stderr, rsign_nosrv.stderr

        rsign = run([
            str(SRV), "sign", str(unsigned_path),
            "--server", base, "--root-keys", str(pinned_root),
            "--key", str(key_bob), "-o", str(signed_out),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "UNSIGNED RELEASE REVIEW" in rsign.stdout, rsign.stdout
        assert "mods/custommod-1.0.jar" in rsign.stdout, rsign.stdout

        st, _, app_r = req_raw(
            op_bob, f"{base}/api/admin/bundle/apply", method="POST",
            data=signed_out.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, app_r)

        # Now that the signed release is published, the promoted draft blobs MUST be public at /files/<sha>
        # and removed from private data/draft-blobs/
        for df in (df1, df2, df3):
            st_pub, _, _ = req_raw(op_anon, f"{base}/files/{df['sha256']}")
            assert st_pub == 200, f"Published blob {df['sha256']} should be public after apply (HTTP {st_pub})"
            assert not (data / "draft-blobs" / df["sha256"]).exists()

        # Sync the UI-built pack with real Java packsync.jar!
        g_ui = tmp / "game_ui_built"
        rs_ui = run(["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR),
                     "sync", f"{base}/packs/ui-built-1.21.1/full/manifest.json", str(g_ui)])
        assert "0 failed" in rs_ui.stdout and (g_ui / "mods/custommod-1.0.jar").is_file()
        assert (g_ui / "config/custom.json").read_text().strip() == '{"mode":"full"}'

        # Import live pack back into a draft
        st, _, imp_r = req_raw(
            op_bob, f"{base}/api/admin/drafts/import/ui-built-1.21.1", method="POST",
            headers={"X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, imp_r)
        assert len(json.loads(imp_r)["files"]) == 2

        # 11. FTS5 search (Web API + CLI), versions API, unsigned unpublish, and CLI parity
        print("[11] Testing FTS5 search (API & CLI), versions API, unsigned unpublish, and CLI parity...")
        st, _, sr = req_raw(op_bob, f"{base}/api/admin/packs/search?q=custommod")
        assert st == 200, (st, sr)
        shits = json.loads(sr)["hits"]
        assert len(shits) == 1 and shits[0]["name"] == "ui-built-1.21.1", shits
        assert "mods/custommod-1.0.jar" in shits[0]["matched_files"], shits

        # CLI local FTS5 search + audit + keys + draft list
        r_cli_s = run([str(SRV), "search", "custommod", "--data", str(data), "--root-keys", str(pinned_root)])
        assert "ui-built-1.21.1" in r_cli_s.stdout, r_cli_s.stdout
        r_cli_a = run([str(SRV), "audit", "--data", str(data)])
        assert "bob" in r_cli_a.stdout, r_cli_a.stdout
        r_cli_d = run([str(SRV), "draft", "list", "--data", str(data)])
        assert "ui-built-1.21.1" in r_cli_d.stdout, r_cli_d.stdout

        # Read-only live-draft snapshot for Pack Builder Diff View (does not create/overwrite a draft)
        st_ld, _, ld_b = req_raw(op_bob, f"{base}/api/admin/packs/ui-built-1.21.1/live-draft")
        assert st_ld == 200, (st_ld, ld_b)
        ld_j = json.loads(ld_b)
        assert ld_j["name"] == "ui-built-1.21.1" and len(ld_j["files"]) > 0, ld_j
        st_ld404, _, _ = req_raw(op_bob, f"{base}/api/admin/packs/nonexistent-pack/live-draft")
        assert st_ld404 == 404, st_ld404

        # Unsigned unpublish from Web UI -> local sign -> apply
        st, _, uu = req_raw(
            op_bob, f"{base}/api/admin/packs/ui-built-1.21.1/unpublish-unsigned", method="POST",
            headers={"X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, uu)
        uu_obj = json.loads(uu)
        uu_file = tmp / uu_obj["filename"]
        uu_file.write_text(json.dumps(uu_obj["proposal"], indent=2))
        uu_signed = tmp / "uu_signed.psbundle"
        run([str(SRV), "sign", str(uu_file), "--server", base, "--root-keys", str(pinned_root),
             "--key", str(key_bob), "-o", str(uu_signed),
             "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        st, _, uu_app = req_raw(
            op_bob, f"{base}/api/admin/bundle/apply", method="POST",
            data=uu_signed.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200, (st, uu_app)
        # FTS5 search should immediately no longer return the unpublished pack!
        st, _, sr2 = req_raw(op_bob, f"{base}/api/admin/packs/search?q=custommod")
        assert st == 200 and json.loads(sr2)["hits"] == []

        # 12. Legacy /api/admin/keys removed + Admin packsync-srv download + live-draft diff endpoint
        print("[12] Testing legacy /api/admin/keys removal, Admin packsync-srv binary download & read-only live-draft snapshot...")
        st, _, _ = req_raw(op_bob, f"{base}/api/admin/keys/download")
        assert st == 404, f"Legacy /api/admin/keys/download should be removed (404), got {st}"
        st, _, _ = req_raw(
            op_bob, f"{base}/api/admin/keys", method="POST",
            data=b"{}", headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob},
        )
        assert st == 404, f"Legacy POST /api/admin/keys should be removed (404), got {st}"

        # /api/admin/me exposes server_binary platform info
        st, _, me_b = req_raw(op_bob, f"{base}/api/admin/me")
        assert st == 200
        me_info = json.loads(me_b)
        assert "server_binary" in me_info and me_info["server_binary"].get("os") and me_info["server_binary"].get("arch"), me_info
        assert "key_management_enabled" not in me_info, me_info

        # Authenticated OIDC admin can stream packsync-srv binary (exact SHA-256 match); HEAD works; anon=401, active CLI token=403
        st_mt_dl, _, mt_dl_b = req_raw(
            op_bob, f"{base}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "dl-scope-check", "ttl_mins": 5, "scope": "pack-publish"}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob},
        )
        assert st_mt_dl == 200, (st_mt_dl, mt_dl_b)
        dl_check_tok = json.loads(mt_dl_b)["token"]
        st_dl_anon, _, _ = req_raw(op_anon, f"{base}/api/admin/download/packsync-srv")
        assert st_dl_anon == 401, st_dl_anon
        st_dl_tok, _, _ = req_raw(op_anon, f"{base}/api/admin/download/packsync-srv", headers={"Authorization": f"Bearer {dl_check_tok}"})
        assert st_dl_tok == 403, st_dl_tok
        st_dl_head, hdrs_head, body_head = req_raw(op_bob, f"{base}/api/admin/download/packsync-srv", method="HEAD")
        assert st_dl_head == 200 and body_head == b"" and int(hdrs_head.get("content-length", "0")) == SRV.stat().st_size, (st_dl_head, hdrs_head)
        st_dl, hdrs_dl, bin_bytes = req_raw(op_bob, f"{base}/api/admin/download/packsync-srv")
        assert st_dl == 200, st_dl
        assert 'filename="packsync-srv"' in hdrs_dl.get("content-disposition", ""), hdrs_dl
        assert hdrs_dl.get("cache-control") == "no-store", hdrs_dl
        assert hashlib.sha256(bin_bytes).hexdigest() == hashlib.sha256(SRV.read_bytes()).hexdigest(), "Downloaded packsync-srv SHA-256 mismatch!"

        # Restart with per-user key_bindings for remaining tests
        srv.terminate()
        srv.wait(timeout=5)
        srv = start_server(data, port, pinned_root, idp, key_bindings=f"alice={alice_kid},bob={bob_kid}")

        # 13. Security regression tests (XSS escaping, CSP/headers, CLI token scoping, signed aux files, logout revocation, loader SSRF, offline sign index validation)
        print("[13] Running security regression tests (XSS, headers, CLI token scope, signed aux files, logout revocation, offline sign)...")

        # 13a. /auth/callback?error= does NOT reflect untrusted text/HTML, carries strict CSP, and does not wipe tx cookie without valid state
        xss_url = f"{base}/auth/callback?error=" + urllib.parse.quote("<script>alert(1)</script>") + "&error_description=" + urllib.parse.quote("<img src=x onerror=alert(2)>")
        st, hdrs, body = req_raw(op_anon, xss_url)
        assert st == 403, st
        assert b"<script>" not in body and b"alert(1)" not in body, body
        assert b"<img " not in body and b"alert(2)" not in body, body
        assert b"authentication_error" in body, body
        assert "set-cookie" not in hdrs, f"Unauthenticated error callback must not emit Set-Cookie: {hdrs}"
        assert hdrs.get("x-frame-options") == "DENY", hdrs
        assert "default-src 'none'" in hdrs.get("content-security-policy", ""), hdrs

        # 13b. Tampered packsync-installer.jar inside validly signed .psbundle MUST be rejected!
        fresh_inst_b = tmp / "fresh_inst.psbundle"
        run([
            str(SRV), "bundle", str(pack1),
            "--base-url", base, "--server", base,
            "--key", str(key_bob), "--root-keys", str(pinned_root),
            "--client-jar", str(JAR), "--out", str(fresh_inst_b),
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        tampered_inst_b = tmp / "tampered_inst.psbundle"
        with zipfile.ZipFile(fresh_inst_b) as zin, zipfile.ZipFile(tampered_inst_b, "w") as zout:
            for item in zin.infolist():
                d = zin.read(item.filename)
                if item.filename == "packsync-installer.jar":
                    d = d + b"EVIL"
                zout.writestr(item, d)
        st, _, err_inst = req_raw(
            op_bob, f"{base}/api/admin/bundle/preview", method="POST",
            data=tampered_inst_b.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob},
        )
        assert st == 400 and b"SHA-256 mismatch" in err_inst, (st, err_inst)

        # 13c. CLI token scoping: allowed on blobs/check & status, FORBIDDEN on keys/gc/drafts/tokens/bundle
        st, _, tok2_b = req_raw(
            op_bob, f"{base}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "scope-test", "ttl_mins": 15}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob},
        )
        assert st == 200
        scoped_tok = json.loads(tok2_b)["token"]
        cli_hdr = {"Authorization": f"Bearer {scoped_tok}", "Content-Type": "application/json"}
        st, _, _ = req_raw(op_anon, f"{base}/api/admin/blobs/check", method="POST", data=b'{"hashes":[]}', headers=cli_hdr)
        assert st == 200, st
        for forbidden_method, forbidden_path, payload in [
            ("GET", "/admin", None),
            ("GET", "/admin/app.js", None),
            ("GET", "/api/admin/download/packsync-srv", None),
            ("POST", "/api/admin/gc", b'{"grace_secs":3600,"dry_run":true}'),
            ("GET", "/api/admin/drafts", None),
            ("POST", "/api/admin/tokens", b'{"label":"nested"}'),
            ("POST", "/api/admin/bundle/preview", b"not-a-zip"),
        ]:
            st, _, fb = req_raw(op_anon, f"{base}{forbidden_path}", method=forbidden_method, data=payload, headers=cli_hdr)
            assert st == 403, f"Expected 403 for CLI token on {forbidden_method} {forbidden_path}, got {st}: {fb}"

        # 13d. Path traversal in /api/admin/versions/loader rejected with 400
        st, _, _ = req_raw(op_bob, f"{base}/api/admin/versions/loader?loader=fabric&minecraft=../../etc")
        assert st == 400, st

        # 13e. Offline `sign` rejects tampered index_payload (javascript: URL)
        bad_prop = json.loads(unsigned_path.read_text())
        bad_prop["index_payload"]["installer"] = "javascript:alert(1)"
        bad_prop_path = tmp / "bad_prop.psunsigned"
        bad_prop_path.write_text(json.dumps(bad_prop))
        r_bad_sign = run(
            [str(SRV), "sign", str(bad_prop_path), "--key", str(key_bob), "--root-keys", str(pinned_root),
             "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS"],
            check=False,
        )
        assert r_bad_sign.returncode != 0, "sign MUST reject javascript: URL in index_payload"

        # 13f. Server-side session revocation on /auth/logout: replaying saved cookie returns 401!
        saved_cookie = "; ".join(f"{c.name}={c.value}" for c in cj_bob if c.name == "packsync_session")
        assert saved_cookie, "expected packsync_session cookie"
        st, _, _ = req_raw(op_bob, f"{base}/auth/logout", method="POST", headers={"X-CSRF-Token": csrf_bob})
        assert st == 200, st
        st, _, _ = req_raw(op_anon, f"{base}/api/admin/me", headers={"Cookie": saved_cookie})
        assert st == 401, f"Stolen cookie after logout MUST be rejected with 401, got {st}"

        # 13g. Strict CSP without 'unsafe-inline' in script-src on /admin & /, plus /admin/app.js auth gate
        st, hdrs_root, _ = req_raw(op_anon, f"{base}/")
        assert st == 200 and "'unsafe-inline'" not in hdrs_root.get("content-security-policy", "").split("script-src")[1].split(";")[0], hdrs_root
        st, _, _ = req_raw(op_anon, f"{base}/admin/app.js")
        assert st == 401, f"Expected 401 for unauthenticated /admin/app.js, got {st}"
        st, hdrs_adm, _ = req_raw(op_alice, f"{base}/admin")
        assert st == 200 and "script-src 'self';" in hdrs_adm.get("content-security-policy", ""), hdrs_adm
        st, _, js_body = req_raw(op_alice, f"{base}/admin/app.js")
        assert st == 200 and b"function loadAll" in js_body, st

        # 13h. GC integer overflow / panic guard (grace_secs = u64::MAX must return 400, not wrap/panic!)
        st, _, gc_ov = req_raw(
            op_alice, f"{base}/api/admin/gc", method="POST",
            data=json.dumps({"grace_secs": 18446744073709551615, "dry_run": True}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_alice},
        )
        assert st == 400 and b"exceeds maximum" in gc_ov, (st, gc_ov)

        # 13i. Authentik `sub`-based key binding is enforced on CLI push tokens too!
        srv.terminate()
        srv.wait(timeout=5)
        srv = start_server(data, port, pub_bundle, idp, key_bindings=f"alice-sub={alice_kid},bob-sub={bob_kid}")
        # Mint CLI token as Alice (whose sub is alice-sub)
        st, _, atok_b = req_raw(
            op_alice, f"{base}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "alice-sub-bind", "ttl_mins": 15}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_alice},
        )
        assert st == 200, (st, atok_b)
        alice_cli_tok = json.loads(atok_b)["token"]
        # Try pushing with Bob's key using Alice's CLI token -> MUST fail because alice-sub is bound to alice_kid!
        r_sub_bypass = run(
            [str(SRV), "push", str(pack1), "--server", base, "--key", str(key_bob),
             "--root-keys", str(pinned_root),
             "--token-env", "ALICE_TOK", "--passphrase-env", "PACKSYNC_TEST_PASS"],
            env={"ALICE_TOK": alice_cli_tok}, check=False,
        )
        assert r_sub_bypass.returncode != 0 and "bound to key" in r_sub_bypass.stderr, r_sub_bypass.stderr

        # 13j. Terminal escape sequences in .psunsigned `created_by` are sanitized in `sign` review
        esc_prop = json.loads(unsigned_path.read_text())
        esc_prop["created_by"] = "attacker\x1b[2J\x1b[H\rfake"
        esc_prop_path = tmp / "esc_prop.psunsigned"
        esc_prop_path.write_text(json.dumps(esc_prop))
        esc_out = tmp / "esc_signed.psbundle"
        r_esc = run([
            str(SRV), "sign", str(esc_prop_path), "--key", str(key_bob), "--root-keys", str(pinned_root),
            "-o", str(esc_out), "--yes", "--allow-index-changes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "\x1b" not in r_esc.stdout and "\r" not in r_esc.stdout, repr(r_esc.stdout)

        # 13k. `sign --push` without explicit --server MUST fail closed (refuse untrusted prop.base_url)
        r_push_nosrv = run([
            str(SRV), "sign", str(unsigned_path), "--key", str(key_bob), "--root-keys", str(pinned_root),
            "--push", "--token-env", "ALICE_TOK", "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], env={"ALICE_TOK": alice_cli_tok}, check=False)
        assert r_push_nosrv.returncode != 0 and "--server" in r_push_nosrv.stderr, r_push_nosrv.stderr

        # 13l. Empty OIDC_REQUIRED_GROUP MUST fail closed at server startup
        r_empty_grp = run([
            str(SRV), "serve", "--data", str(data), "--listen", f"127.0.0.1:{free_port()}",
            "--public-url", base, "--root-keys", str(pinned_root),
            "--oidc-issuer", idp.issuer, "--oidc-client-id", "c",
            "--oidc-required-group", "", "--insecure-dev",
        ], check=False)
        assert r_empty_grp.returncode != 0 and "OIDC_REQUIRED_GROUP" in r_empty_grp.stderr, r_empty_grp.stderr

        # 13m. Cache-Control: no-store on /api/admin/me and /auth/login
        st, hdrs_me, _ = req_raw(op_alice, f"{base}/api/admin/me")
        assert st == 200 and hdrs_me.get("cache-control") == "no-store", (st, hdrs_me)
        st, hdrs_login, _ = req_raw(op_anon, f"{base}/auth/login")
        assert st in (302, 307) and hdrs_login.get("cache-control") == "no-store", (st, hdrs_login)

        # 13n. `search --server http://example.com` refuses plaintext non-loopback HTTP before sending Bearer token
        r_http_search = run([
            str(SRV), "search", "sodium", "--server", "http://example.com",
            "--token-env", "ALICE_TOK",
        ], env={"ALICE_TOK": alice_cli_tok}, check=False)
        assert r_http_search.returncode != 0 and "non-HTTPS" in r_http_search.stderr, r_http_search.stderr

        # 13o. CLI `sessions list` & `sessions revoke --user alice` immediately invalidates Alice's active session
        r_sess_list = run([str(SRV), "sessions", "list", "--data", str(data)])
        assert "alice" in r_sess_list.stdout, r_sess_list.stdout
        r_sess_rev = run([str(SRV), "sessions", "revoke", "--user", "alice", "--data", str(data)])
        assert "Revoked" in r_sess_rev.stdout, r_sess_rev.stdout
        st, _, _ = req_raw(op_alice, f"{base}/api/admin/me")
        assert st == 401, f"Expected 401 after CLI session revocation for alice, got {st}"

        # 13p. POST /api/admin/publish rejects duplicate (pack, variant) manifests with a fresh signed index
        dup_bundle = tmp / "dup_check.psbundle"
        run([
            str(SRV), "bundle", str(pack1),
            "--base-url", base, "--server", base,
            "--key", str(key_alice), "--root-keys", str(pinned_root),
            "--out", str(dup_bundle), "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        with zipfile.ZipFile(dup_bundle, "r") as zf:
            idx_env = json.loads(zf.read("packs/index.json"))
            mf_env = json.loads(zf.read("packs/survival-1.21.1/full/manifest.json"))
        dup_req = json.dumps({
            "action": "publish",
            "index_envelope": idx_env,
            "manifests": [
                {"pack": "survival-1.21.1", "variant": "full", "envelope": mf_env},
                {"pack": "survival-1.21.1", "variant": "full", "envelope": mf_env},
            ],
        }).encode()
        st, _, dup_body = req_raw(
            op_anon, f"{base}/api/admin/publish", method="POST", data=dup_req,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {alice_cli_tok}"},
        )
        assert st == 400 and b"duplicate manifest" in dup_body, (st, dup_body)

        # Publish survival-1.21.1 cleanly as Alice so Java client tests can sync it
        run([
            str(SRV), "push", str(pack1), "--server", base, "--key", str(key_alice),
            "--root-keys", str(pinned_root), "--token-env", "ALICE_TOK",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], env={"ALICE_TOK": alice_cli_tok})

        # 13q. Java client fails closed on symlinked target file and duplicate JSON keys in signed envelope
        g_sym = tmp / "game_symlink_test"
        (g_sym / "mods").mkdir(parents=True)
        outside = tmp / "outside_target.jar"
        outside.write_bytes(b"do-not-overwrite")
        os.symlink(outside, g_sym / "mods/sodium-0.6.5.jar")
        r_sym = run(
            ["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR),
             "sync", f"{base}/packs/survival-1.21.1/full/manifest.json", str(g_sym)],
            check=False,
        )
        assert r_sym.returncode != 0 and "SecurityViolationException" in (r_sym.stderr + r_sym.stdout), (r_sym.returncode, r_sym.stdout, r_sym.stderr)
        assert outside.read_bytes() == b"do-not-overwrite", "symlink target was modified!"

        dup_env_path = tmp / "dup_env.json"
        raw_mf = (data / "packs/survival-1.21.1/full/manifest.json").read_text()
        dup_env_path.write_text(raw_mf.replace('"format":', '"format": "bogus", "format":', 1))
        r_dup_json = run(
            ["java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR), "verify", "--server", base, str(dup_env_path)],
            check=False,
        )
        assert r_dup_json.returncode != 0 and "duplicate key" in (r_dup_json.stderr + r_dup_json.stdout), (r_dup_json.stdout, r_dup_json.stderr)

        # 13r. Pre-commit PUT /api/admin/blobs/<sha> stages privately (404 on /files/<sha>) until committed
        staged_bytes = b"pre-commit-private-blob-content-12345"
        staged_sha = hashlib.sha256(staged_bytes).hexdigest()
        st, _, _ = req_raw(
            op_anon, f"{base}/api/admin/blobs/{staged_sha}", method="PUT",
            data=staged_bytes,
            headers={"Authorization": f"Bearer {alice_cli_tok}", "Content-Type": "application/octet-stream"},
        )
        assert st == 201, st
        st_pub, _, _ = req_raw(op_anon, f"{base}/files/{staged_sha}")
        assert st_pub == 404, f"Uncommitted pushed blob leaked at /files/{staged_sha} (HTTP {st_pub})!"

        # 13s. Single-use OIDC state replay prevention (second callback rejected before token exchange)
        class _NoRedir(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None
        op_no_redir = urllib.request.build_opener(_NoRedir)
        st_l, hdrs_l, _ = req_raw(op_no_redir, f"{base}/auth/login")
        assert st_l in (302, 307), st_l
        loc = hdrs_l.get("location", "")
        tx_set_cookie = hdrs_l.get("set-cookie", "").split(";", 1)[0]
        state_val = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)["state"][0]
        cb_url = f"{base}/auth/callback?code=bogus-code&state={urllib.parse.quote(state_val)}"
        calls_before = idp.token_calls
        st_cb1, _, b_cb1 = req_raw(op_no_redir, cb_url, headers={"Cookie": tx_set_cookie})
        assert st_cb1 == 401, (st_cb1, b_cb1)
        calls_after_first = idp.token_calls
        assert calls_after_first == calls_before + 1
        st_cb2, _, b_cb2 = req_raw(op_no_redir, cb_url, headers={"Cookie": tx_set_cookie})
        assert st_cb2 == 401 and b"already used or expired" in b_cb2, (st_cb2, b_cb2)
        assert idp.token_calls == calls_after_first, "Replayed OIDC state must NOT contact IdP token_endpoint!"

        # 13t. Offline `sign --server --yes` blocks tampered installer_sha256 in .psunsigned
        tampered_prop = json.loads(json.dumps(exp["proposal"]))
        tampered_prop["index_payload"]["installer"] = f"{base}/packsync-installer.jar"
        tampered_prop["index_payload"]["installer_sha256"] = "0" * 64
        tampered_prop_path = tmp / "tampered_installer.psunsigned"
        tampered_prop_path.write_text(json.dumps(tampered_prop, indent=2))
        r_tamp_sign = run([
            str(SRV), "sign", str(tampered_prop_path),
            "--server", base, "--root-keys", str(pinned_root),
            "--key", str(key_bob), "-o", str(tmp / "should_fail.psbundle"),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_tamp_sign.returncode != 0 and "INSTALLER CHANGED" in r_tamp_sign.stderr, (
            r_tamp_sign.returncode, r_tamp_sign.stdout, r_tamp_sign.stderr
        )

        # 13u. Local publish & unpublish refuse to merge/re-sign a tampered existing packs/index.json
        local_data = tmp / "local_tamper_data"
        shutil.copytree(data / "packs", local_data / "packs")
        idx_f = local_data / "packs" / "index.json"
        idx_env_bad = json.loads(idx_f.read_text())
        ml_b = bytearray(base64.b64decode(idx_env_bad["signatures"][0]["ml_dsa_87"]))
        ml_b[0] ^= 0xFF
        idx_env_bad["signatures"][0]["ml_dsa_87"] = base64.b64encode(bytes(ml_b)).decode()
        idx_f.write_text(json.dumps(idx_env_bad))
        shutil.copytree(data / "client", local_data / "client", dirs_exist_ok=True)
        r_loc_pub = run([
            str(SRV), "publish", str(pack1), "--data", str(local_data),
            "--base-url", base, "--key", str(key_alice), "--root-keys", str(pinned_root),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_loc_pub.returncode != 0 and "unverified existing packs/index.json" in r_loc_pub.stderr, r_loc_pub.stderr
        r_loc_unpub = run([
            str(SRV), "unpublish", "survival-1.21.1", "--data", str(local_data),
            "--key", str(key_alice), "--root-keys", str(pinned_root),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_loc_unpub.returncode != 0 and "unverified existing packs/index.json" in r_loc_unpub.stderr, r_loc_unpub.stderr

        # 13v. Production OIDC server fails closed if SESSION_SECRET is unset/empty
        r_no_sec = run([
            str(SRV), "serve", "--data", str(data), "--listen", f"127.0.0.1:{free_port()}",
            "--public-url", "https://packs.example.com",
            "--oidc-issuer", "https://auth.example.com/application/o/packsync/",
            "--oidc-client-id", "c", "--oidc-required-group", "packsync-maintainers",
        ], env={"SESSION_SECRET": ""}, check=False)
        assert r_no_sec.returncode != 0 and "SESSION_SECRET" in r_no_sec.stderr, r_no_sec.stderr

        # 13w. Unified offboarding (`sessions revoke --user alice --with-tokens`) + reserved/trailing-dot pack names rejected
        r_rev_both = run([str(SRV), "sessions", "revoke", "--user", "alice", "--with-tokens", "--data", str(data)])
        assert "CLI token(s)" in r_rev_both.stdout, r_rev_both.stdout
        st_tok_after, _, _ = req_raw(
            op_anon, f"{base}/api/admin/me",
            headers={"Authorization": f"Bearer {alice_cli_tok}"},
        )
        assert st_tok_after == 401, f"Expected Alice CLI token revoked, got {st_tok_after}"

        idp.next_user = {"sub": "bob-sub", "preferred_username": "bob", "email": "bob@example.com", "groups": ["packsync-maintainers"]}
        _, op_bob2 = make_opener()
        st_l2, _, _ = oidc_login(op_bob2, base)
        assert st_l2 in (302, 307), st_l2
        st_m2, _, me_b2 = req_raw(op_bob2, f"{base}/api/admin/me")
        assert st_m2 == 200, st_m2
        csrf_bob2 = json.loads(me_b2)["csrf_token"]
        for bad_pack in ("con", "nul", "foo."):
            st_bp, _, _ = req_raw(
                op_bob2, f"{base}/api/admin/drafts/{bad_pack}", method="PUT",
                data=json.dumps({"name": bad_pack, "clean": ["mods"], "files": [], "variants": {"full": {}}}).encode(),
                headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob2},
            )
            assert st_bp == 400, f"Expected 400 for invalid pack name '{bad_pack}', got {st_bp}"

        # 13x. Unreferenced blob stuffed into a validly signed .psbundle MUST be rejected (no arbitrary file hosting)
        unpub_rogue_src = tmp / "unpub_rogue_src.psbundle"
        run([
            str(SRV), "bundle-unpublish", "survival-1.21.1",
            "--server", base, "--key", str(key_bob), "--root-keys", str(pinned_root),
            "-o", str(unpub_rogue_src), "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        rogue_payload = b"arbitrary-unsigned-file-bytes"
        rogue_sha = hashlib.sha256(rogue_payload).hexdigest()
        rogue_bundle_bytes = io.BytesIO()
        with zipfile.ZipFile(unpub_rogue_src, "r") as zin, zipfile.ZipFile(rogue_bundle_bytes, "w") as zout:
            for item in zin.infolist():
                zout.writestr(item, zin.read(item.filename))
            zout.writestr(f"blobs/{rogue_sha}", rogue_payload)
        st_rb, _, b_rb = req_raw(
            op_bob2, f"{base}/api/admin/bundle/preview", method="POST",
            data=rogue_bundle_bytes.getvalue(),
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_bob2},
        )
        assert st_rb == 400 and b"unreferenced blob" in b_rb, (st_rb, b_rb)
        assert not (data / "blobs" / rogue_sha).exists()

        # 13y. Offline `sign --server --yes` fails closed on unreachable server AND on injected mrpack launcher bundle
        r_unreach = run([
            str(SRV), "sign", str(tampered_prop_path),
            "--server", f"http://127.0.0.1:{free_port()}",
            "--key", str(key_bob), "-o", str(tmp / "should_fail_unreach.psbundle"),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_unreach.returncode != 0 and "cannot verify untouched index entries" in r_unreach.stderr, (
            r_unreach.returncode, r_unreach.stderr
        )

        # Import survival-1.21.1 draft, export proposal, then inject a malicious mrpack into touched pack
        st_imp_s, _, _ = req_raw(
            op_bob2, f"{base}/api/admin/drafts/import/survival-1.21.1", method="POST",
            headers={"X-CSRF-Token": csrf_bob2},
        )
        assert st_imp_s == 200, st_imp_s
        st_exp_s, _, b_exp_s = req_raw(
            op_bob2, f"{base}/api/admin/drafts/survival-1.21.1/export-unsigned", method="POST",
            headers={"X-CSRF-Token": csrf_bob2},
        )
        assert st_exp_s == 200, (st_exp_s, b_exp_s)
        mr_prop = json.loads(b_exp_s)["proposal"]
        for p_entry in mr_prop["index_payload"]["packs"]:
            if p_entry["name"] == "survival-1.21.1":
                p_entry["variants"]["full"]["mrpack"] = f"{base}/packs/survival-1.21.1/full/pack.mrpack"
                p_entry["variants"]["full"]["mrpack_sha256"] = "1" * 64
        mr_prop_path = tmp / "tampered_mrpack.psunsigned"
        mr_prop_path.write_text(json.dumps(mr_prop, indent=2))
        r_mr_sign = run([
            str(SRV), "sign", str(mr_prop_path),
            "--server", base, "--root-keys", str(pinned_root),
            "--key", str(key_bob), "-o", str(tmp / "should_fail_mrpack.psbundle"),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_mr_sign.returncode != 0 and "LAUNCHER BUNDLE CHANGED" in r_mr_sign.stderr, (
            r_mr_sign.returncode, r_mr_sign.stderr
        )

        # 13z. Java client `isUpToDate` rejects a pre-existing symlink pointing to a hash-matching file outside gameDir
        g_sym2 = tmp / "game_sym_uptodate"
        (g_sym2 / "mods").mkdir(parents=True)
        outside_copy = tmp / "outside_matching_mod.jar"
        surv_mf_raw = json.loads((data / "packs/survival-1.21.1/full/manifest.json").read_text())
        surv_mf_inner = json.loads(base64.b64decode(surv_mf_raw["payload_b64"]))
        first_file = surv_mf_inner["files"][0]
        outside_copy.write_bytes((data / "blobs" / first_file["sha256"]).read_bytes())
        target_in_game = g_sym2 / first_file["path"]
        target_in_game.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(outside_copy, target_in_game)
        r_sym2 = run([
            "java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR),
            "sync", f"{base}/packs/survival-1.21.1/full/manifest.json", str(g_sym2),
        ], check=False)
        assert r_sym2.returncode != 0 and "symbolic link" in (r_sym2.stdout + r_sym2.stderr), (
            r_sym2.returncode, r_sym2.stdout, r_sym2.stderr
        )

        # 14a. Stateless /auth/login must not write to SQLite (no unauthenticated DB write amplification)
        import sqlite3
        with sqlite3.connect(data / ".packsync.db") as conn:
            before_consumed = conn.execute("SELECT COUNT(*) FROM consumed_oidc_states").fetchone()[0]
        for _ in range(10):
            st_fl, _, _ = req_raw(op_anon, f"{base}/auth/login")
            assert st_fl in (302, 307), st_fl
        with sqlite3.connect(data / ".packsync.db") as conn:
            after_consumed = conn.execute("SELECT COUNT(*) FROM consumed_oidc_states").fetchone()[0]
        assert after_consumed == before_consumed, (before_consumed, after_consumed)

        # 14b. `sessions revoke --sub <sub_id> --with-tokens` revokes both session and CLI token by immutable sub
        st_tok_b2, _, tok_b2_raw = req_raw(
            op_bob2, f"{base}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "bob-sub-revoke-test", "ttl_mins": 15}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob2},
        )
        assert st_tok_b2 == 200, (st_tok_b2, tok_b2_raw)
        bob_tok2 = json.loads(tok_b2_raw)["token"]

        # Push >4 new blobs simultaneously (regression for Rayon thread pool vs server MAX_CONCURRENT_UPLOADS=4)
        for bi in range(10):
            (pack1 / "config" / f"extra-{bi}.json").write_text(f'{{"idx": {bi}}}\n')
        r_push_many = run(
            [str(SRV), "push", str(pack1), "--server", base, "--key", str(key_bob),
             "--root-keys", str(pinned_root), "--token-env", "BOB_TOK2", "--passphrase-env", "PACKSYNC_TEST_PASS"],
            env={"BOB_TOK2": bob_tok2},
        )
        assert "Uploading 10 missing blob(s)" in r_push_many.stdout and "PUSH OK" in r_push_many.stdout, (
            r_push_many.stdout, r_push_many.stderr
        )

        r_sess_sub_list = run([str(SRV), "sessions", "list", "--sub", "bob-sub", "--data", str(data)])
        assert "bob-sub" in r_sess_sub_list.stdout, r_sess_sub_list.stdout
        r_sess_sub_rev = run([
            str(SRV), "sessions", "revoke", "--sub", "bob-sub", "--with-tokens", "--data", str(data)
        ])
        assert "Revoked" in r_sess_sub_rev.stdout and "CLI token(s)" in r_sess_sub_rev.stdout, r_sess_sub_rev.stdout
        st_b2_after, _, _ = req_raw(op_bob2, f"{base}/api/admin/me")
        assert st_b2_after == 401, f"Expected bob2 session revoked via --sub, got {st_b2_after}"
        st_bt2_after, _, _ = req_raw(op_anon, f"{base}/api/admin/me", headers={"Authorization": f"Bearer {bob_tok2}"})
        assert st_bt2_after == 401, f"Expected bob2 CLI token revoked via --sub --with-tokens, got {st_bt2_after}"

        # 14c. Java client rejects symlinked .packsync/state.json
        g_sym_state = tmp / "game_sym_state"
        (g_sym_state / ".packsync").mkdir(parents=True)
        outside_state = tmp / "outside_state.json"
        outside_state.write_text("keep-me")
        os.symlink(outside_state, g_sym_state / ".packsync" / "state.json")
        r_sym_st = run([
            "java", f"-Dpacksync.root={pinned_root}", "-jar", str(JAR),
            "sync", f"{base}/packs/survival-1.21.1/full/manifest.json", str(g_sym_state),
        ], check=False)
        assert r_sym_st.returncode != 0 and "symbolic link" in (r_sym_st.stdout + r_sym_st.stderr), (
            r_sym_st.returncode, r_sym_st.stdout, r_sym_st.stderr
        )
        assert outside_state.read_text() == "keep-me"

        # 14d. Offline `sign --server --yes` blocks fake-404 live index, new-pack mrpack injection, and off-origin index URLs
        class _Fake404Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(404)
                self.end_headers()
            def log_message(self, fmt, *args):
                pass
        fake404_port = free_port()
        fake404_srv = http.server.HTTPServer(("127.0.0.1", fake404_port), _Fake404Handler)
        threading.Thread(target=fake404_srv.serve_forever, daemon=True).start()
        try:
            r_404 = run([
                str(SRV), "sign", str(tampered_prop_path),
                "--server", f"http://127.0.0.1:{fake404_port}",
                "--key", str(key_bob), "-o", str(tmp / "should_fail_404.psbundle"),
                "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
            ], check=False)
            assert r_404.returncode != 0 and "LIVE INDEX MISSING" in r_404.stderr, (r_404.returncode, r_404.stderr)
        finally:
            fake404_srv.shutdown()
            fake404_srv.server_close()

        # Brand-new pack with injected mrpack/prism MUST fail `--yes`
        new_pack_mr = json.loads(json.dumps(exp["proposal"]))
        for p_entry in new_pack_mr["index_payload"]["packs"]:
            if p_entry["name"] == "ui-built-1.21.1":
                p_entry["name"] = "brand-new-pack"
                for vn, vi in p_entry["variants"].items():
                    vi["url"] = f"{base}/packs/brand-new-pack/{vn}/manifest.json"
                    vi.pop("manifest_sha256", None)
                p_entry["variants"]["full"]["mrpack"] = f"{base}/packs/brand-new-pack/full/pack.mrpack"
                p_entry["variants"]["full"]["mrpack_sha256"] = "2" * 64
        for m_entry in new_pack_mr["manifests"]:
            if m_entry["pack"] == "ui-built-1.21.1":
                m_entry["pack"] = "brand-new-pack"
                m_entry["payload"]["pack"] = "brand-new-pack"
        new_pack_mr_path = tmp / "new_pack_mr.psunsigned"
        new_pack_mr_path.write_text(json.dumps(new_pack_mr, indent=2))
        r_new_mr = run([
            str(SRV), "sign", str(new_pack_mr_path),
            "--server", base, "--root-keys", str(pinned_root),
            "--key", str(key_bob), "-o", str(tmp / "should_fail_new_mr.psbundle"),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_new_mr.returncode != 0 and "LAUNCHER BUNDLE CHANGED" in r_new_mr.stderr, (r_new_mr.returncode, r_new_mr.stderr)

        # Off-origin manifest URL in index_payload MUST fail `--yes`
        off_origin_prop = json.loads(json.dumps(mr_prop))
        for p_entry in off_origin_prop["index_payload"]["packs"]:
            if p_entry["name"] == "survival-1.21.1":
                p_entry["variants"]["full"].pop("mrpack", None)
                p_entry["variants"]["full"].pop("mrpack_sha256", None)
                p_entry["variants"]["full"]["url"] = "https://evil.example.com/packs/survival-1.21.1/full/manifest.json"
        off_origin_path = tmp / "off_origin.psunsigned"
        off_origin_path.write_text(json.dumps(off_origin_prop, indent=2))
        r_off_orig = run([
            str(SRV), "sign", str(off_origin_path),
            "--server", base, "--root-keys", str(pinned_root),
            "--key", str(key_bob), "-o", str(tmp / "should_fail_origin.psbundle"),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_off_orig.returncode != 0 and "ORIGIN MISMATCH" in r_off_orig.stderr, (r_off_orig.returncode, r_off_orig.stderr)

        # 14e. CLI token listing & revocation follow immutable `sub` across username renames
        idp.next_user = {"sub": "rename-sub", "preferred_username": "alice_old", "email": "r@example.com", "groups": ["packsync-maintainers"]}
        _, op_ren1 = make_opener()
        st_r1, _, _ = oidc_login(op_ren1, base)
        assert st_r1 in (302, 307), st_r1
        csrf_r1 = json.loads(req_raw(op_ren1, f"{base}/api/admin/me")[2])["csrf_token"]
        st_rt, _, rt_b = req_raw(
            op_ren1, f"{base}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "rename-tok", "ttl_mins": 15}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_r1},
        )
        assert st_rt == 200, (st_rt, rt_b)
        ren_tok_id = json.loads(rt_b)["info"]["id"]
        # Same sub logs in after username change -> still sees & can revoke token!
        idp.next_user = {"sub": "rename-sub", "preferred_username": "alice_new", "email": "r@example.com", "groups": ["packsync-maintainers"]}
        _, op_ren2 = make_opener()
        st_r2, _, _ = oidc_login(op_ren2, base)
        assert st_r2 in (302, 307), st_r2
        csrf_r2 = json.loads(req_raw(op_ren2, f"{base}/api/admin/me")[2])["csrf_token"]
        st_rl, _, rl_b = req_raw(op_ren2, f"{base}/api/admin/tokens")
        assert st_rl == 200 and any(t["id"] == ren_tok_id for t in json.loads(rl_b)), (st_rl, rl_b)
        st_rd, _, _ = req_raw(op_ren2, f"{base}/api/admin/tokens/{ren_tok_id}", method="DELETE", headers={"X-CSRF-Token": csrf_r2})
        assert st_rd == 200, st_rd

        # 14f. Draft expires_days overflow / integer-wrap guard (must return 400, not wrap or panic)
        for bad_exp in (3651, 100_000_000_000, 18446744073709551615):
            st_exp, _, b_exp = req_raw(
                op_ren2, f"{base}/api/admin/drafts/exp-test-pack", method="PUT",
                data=json.dumps({
                    "name": "exp-test-pack", "expires_days": bad_exp,
                    "clean": ["mods"], "files": [], "variants": {"full": {}},
                }).encode(),
                headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_r2},
            )
            assert st_exp == 400 and b"exceeds maximum" in b_exp, (bad_exp, st_exp, b_exp)

        # 14g. Top-level packsync.jar is reserved on server (upload + draft)
        st_pj, _, b_pj = req_raw(
            op_ren2, f"{base}/api/admin/drafts/upload?path=packsync.jar", method="POST",
            data=b"fake-trojan-agent",
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_r2},
        )
        assert st_pj == 400 and b"packsync.jar" in b_pj, (st_pj, b_pj)
        st_pd, _, b_pd = req_raw(
            op_ren2, f"{base}/api/admin/drafts/pj-test-pack", method="PUT",
            data=json.dumps({
                "name": "pj-test-pack", "clean": ["mods"],
                "files": [{"path": "PACKSYNC.JAR", "sha256": "a" * 64, "size": 10, "source": "blob"}],
                "variants": {"full": {}},
            }).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_r2},
        )
        assert st_pd == 400 and b"packsync.jar" in b_pd, (st_pd, b_pd)

        # 14h. Offline `sign --server --yes` displays sanitized description, blocks revision mismatch,
        # blocks manifest-vs-index mismatch, and blocks rolled-back live index/manifest
        # First re-import & export a fresh proposal against current live revision
        st_imp_f, _, _ = req_raw(
            op_ren2, f"{base}/api/admin/drafts/import/survival-1.21.1", method="POST",
            headers={"X-CSRF-Token": csrf_r2},
        )
        assert st_imp_f == 200, st_imp_f
        st_exp_f, _, b_exp_f = req_raw(
            op_ren2, f"{base}/api/admin/drafts/survival-1.21.1/export-unsigned", method="POST",
            headers={"X-CSRF-Token": csrf_r2},
        )
        assert st_exp_f == 200, (st_exp_f, b_exp_f)
        desc_prop = json.loads(b_exp_f)["proposal"]
        for p_entry in desc_prop["index_payload"]["packs"]:
            if p_entry["name"] == "survival-1.21.1":
                p_entry["description"] = "Official SMP\x1b[31m Pack"
        desc_prop_path = tmp / "desc_prop.psunsigned"
        desc_prop_path.write_text(json.dumps(desc_prop, indent=2))
        r_desc = run([
            str(SRV), "sign", str(desc_prop_path),
            "--server", base, "--root-keys", str(pinned_root),
            "--key", str(key_bob), "-o", str(tmp / "desc_signed.psbundle"),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        assert "desc: Official SMP?[31m Pack" in r_desc.stdout and "\x1b" not in r_desc.stdout, r_desc.stdout
        assert "rev 5 -> rev 6" in r_desc.stdout, r_desc.stdout

        # Stale/jumped revision proposal MUST be blocked under --yes
        jumped_prop = json.loads(json.dumps(desc_prop))
        jumped_prop["index_payload"]["revision"] += 5
        jumped_prop["manifests"][0]["payload"]["revision"] += 5
        for p_entry in jumped_prop["index_payload"]["packs"]:
            if p_entry["name"] == jumped_prop["manifests"][0]["pack"]:
                vi = p_entry["variants"][jumped_prop["manifests"][0]["variant"]]
                vi["revision"] = jumped_prop["manifests"][0]["payload"]["revision"]
                vi.pop("manifest_sha256", None)
        jumped_path = tmp / "jumped_prop.psunsigned"
        jumped_path.write_text(json.dumps(jumped_prop, indent=2))
        r_jump = run([
            str(SRV), "sign", str(jumped_path),
            "--server", base, "--root-keys", str(pinned_root),
            "--key", str(key_bob), "-o", str(tmp / "jump_fail.psbundle"),
            "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ], check=False)
        assert r_jump.returncode != 0 and "INDEX REVISION MISMATCH" in r_jump.stderr and "MANIFEST REVISION MISMATCH" in r_jump.stderr, (
            r_jump.returncode, r_jump.stderr
        )

        # Serve older signed index & manifest on a mock server whose workstation high-water mark is higher -> MUST fail!
        live_idx_now = (data / "packs/index.json").read_bytes()
        live_mf_now = (data / "packs/survival-1.21.1/full/manifest.json").read_bytes()
        rb_port = free_port()
        rb_base = f"http://127.0.0.1:{rb_port}"

        class _RbHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/packs/index.json":
                    body = live_idx_now
                elif self.path.endswith("/manifest.json"):
                    body = live_mf_now
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, fmt, *args):
                pass

        rb_srv = ThreadingHTTPServer(("127.0.0.1", rb_port), _RbHandler)
        threading.Thread(target=rb_srv.serve_forever, daemon=True).start()
        try:
            kr = json.loads(KNOWN_REVS_PATH.read_text()) if KNOWN_REVS_PATH.exists() else {"servers": {}}
            kr.setdefault("servers", {})[rb_base] = {"index_revision": 999, "manifests": {"survival-1.21.1/full": 999}}
            KNOWN_REVS_PATH.write_text(json.dumps(kr))
            rb_prop = json.loads(json.dumps(desc_prop))
            rb_prop["base_url"] = rb_base
            for p_entry in rb_prop["index_payload"]["packs"]:
                for vn, vi in p_entry["variants"].items():
                    vi["url"] = f"{rb_base}/packs/{p_entry['name']}/{vn}/manifest.json"
            rb_prop_path = tmp / "rb_prop.psunsigned"
            rb_prop_path.write_text(json.dumps(rb_prop, indent=2))
            r_rb = run([
                str(SRV), "sign", str(rb_prop_path),
                "--server", rb_base,
                "--key", str(key_bob), "-o", str(tmp / "rb_should_fail.psbundle"),
                "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
            ], check=False)
            assert r_rb.returncode != 0 and "LIVE INDEX ROLLBACK" in r_rb.stderr and "LIVE MANIFEST ROLLBACK" in r_rb.stderr, (
                r_rb.returncode, r_rb.stdout, r_rb.stderr
            )
        finally:
            rb_srv.shutdown()
            rb_srv.server_close()

        # 14i. Forged /auth/callback?code=...&state=wrong MUST NOT clear an active OIDC tx cookie
        st_l3, hdrs_l3, _ = req_raw(op_no_redir, f"{base}/auth/login")
        assert st_l3 in (302, 307), st_l3
        tx_cookie3 = hdrs_l3.get("set-cookie", "").split(";", 1)[0]
        st_wrong_st, hdrs_wrong_st, _ = req_raw(
            op_no_redir,
            f"{base}/auth/callback?code=fake&state=wrong-state-value",
            headers={"Cookie": tx_cookie3},
        )
        assert st_wrong_st == 401, st_wrong_st
        assert "packsync_oidc_tx=" not in hdrs_wrong_st.get("set-cookie", ""), (
            f"State mismatch must NOT clear tx cookie: {hdrs_wrong_st}"
        )

        # 14j. Startup PACKSYNC_KEY_BINDINGS fails fast on malformed key_id syntax (rotated-out valid hex warns instead of blocking startup)
        r_bad_bind = run([
            str(SRV), "serve", "--data", str(data), "--listen", f"127.0.0.1:{free_port()}",
            "--public-url", base, "--root-keys", str(pinned_root),
            "--oidc-issuer", idp.issuer, "--oidc-client-id", "c",
            "--oidc-required-group", "packsync-maintainers",
            "--key-bindings", "alice=not-valid-hex-key", "--insecure-dev",
        ], check=False)
        assert r_bad_bind.returncode != 0 and "invalid key_id" in r_bad_bind.stderr, r_bad_bind.stderr

        # 14k. Restrictive permissions on publish.log (0600) and draft-blobs/ (0700)
        assert (os.stat(data / "publish.log").st_mode & 0o777) == 0o600, oct(os.stat(data / "publish.log").st_mode)
        assert (os.stat(data / "draft-blobs").st_mode & 0o777) == 0o700, oct(os.stat(data / "draft-blobs").st_mode)

        # 14l. Fake-404 rollback attack with a rev-1 proposal MUST fail when workstation knows server had rev > 0
        fake404_rb_port = free_port()
        fake404_rb_base = f"http://127.0.0.1:{fake404_rb_port}"
        fake404_rb_srv = ThreadingHTTPServer(("127.0.0.1", fake404_rb_port), _Fake404Handler)
        threading.Thread(target=fake404_rb_srv.serve_forever, daemon=True).start()
        try:
            kr = json.loads(KNOWN_REVS_PATH.read_text()) if KNOWN_REVS_PATH.exists() else {"servers": {}}
            kr.setdefault("servers", {})[fake404_rb_base] = {"index_revision": 5, "manifests": {"survival-1.21.1/full": 5}}
            KNOWN_REVS_PATH.write_text(json.dumps(kr))
            rev1_prop = json.loads(json.dumps(desc_prop))
            rev1_prop["base_url"] = fake404_rb_base
            rev1_prop["index_payload"]["revision"] = 1
            rev1_prop["index_payload"]["installer"] = None
            rev1_prop["index_payload"]["installer_sha256"] = None
            rev1_prop["index_payload"]["packs"] = [
                p_e for p_e in rev1_prop["index_payload"]["packs"] if p_e["name"] == "survival-1.21.1"
            ]
            for p_e in rev1_prop["index_payload"]["packs"]:
                for vn, vi in p_e["variants"].items():
                    vi["url"] = f"{fake404_rb_base}/packs/{p_e['name']}/{vn}/manifest.json"
                    vi["revision"] = 1
                    vi.pop("manifest_sha256", None)
                    vi.pop("mrpack", None)
                    vi.pop("mrpack_sha256", None)
                    vi.pop("prism", None)
                    vi.pop("prism_sha256", None)
            for m_e in rev1_prop["manifests"]:
                m_e["payload"]["revision"] = 1
            rev1_path = tmp / "rev1_fake404.psunsigned"
            rev1_path.write_text(json.dumps(rev1_prop, indent=2))
            r_404_rb = run([
                str(SRV), "sign", str(rev1_path),
                "--server", fake404_rb_base,
                "--key", str(key_bob), "-o", str(tmp / "rev1_404_fail.psbundle"),
                "--yes", "--passphrase-env", "PACKSYNC_TEST_PASS",
            ], check=False)
            assert r_404_rb.returncode != 0 and "LIVE INDEX MISSING" in r_404_rb.stderr and "previously verified revision 5" in r_404_rb.stderr, (
                r_404_rb.returncode, r_404_rb.stderr
            )
        finally:
            fake404_rb_srv.shutdown()
            fake404_rb_srv.server_close()

        # 14d. /admin CSP restricts img-src to cdn.modrinth.com, and CLI tokens cannot read key_bindings in /api/admin/status
        idp.next_user = {"sub": "bob-sub", "preferred_username": "bob", "email": "bob@example.com", "groups": ["packsync-maintainers"]}
        _, op_bob3 = make_opener()
        st_l3, _, _ = oidc_login(op_bob3, base)
        assert st_l3 in (302, 307), st_l3
        st_m3, _, me_b3 = req_raw(op_bob3, f"{base}/api/admin/me")
        assert st_m3 == 200, st_m3
        csrf_bob3 = json.loads(me_b3)["csrf_token"]
        st_adm_csp, hdrs_adm_csp, _ = req_raw(op_bob3, f"{base}/admin")
        assert st_adm_csp == 200, st_adm_csp
        csp_val = hdrs_adm_csp.get("content-security-policy", "")
        assert "img-src 'self' https://cdn.modrinth.com data:" in csp_val, csp_val

        st_st_web, _, b_st_web = req_raw(op_bob3, f"{base}/api/admin/status")
        assert st_st_web == 200 and len(json.loads(b_st_web).get("key_bindings", {})) >= 2, b_st_web
        st_tok_s, _, b_tok_s = req_raw(
            op_bob3, f"{base}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "status-scope-test", "ttl_mins": 10}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_bob3},
        )
        assert st_tok_s == 200, (st_tok_s, b_tok_s)
        tok_s = json.loads(b_tok_s)["token"]
        st_st_cli, _, b_st_cli = req_raw(
            op_anon, f"{base}/api/admin/status",
            headers={"Authorization": f"Bearer {tok_s}"},
        )
        assert st_st_cli == 200 and json.loads(b_st_cli).get("key_bindings") == {}, b_st_cli

        # 14e. In-app per-IP rate limiting + trust-proxy header handling
        srv.terminate()
        srv.wait(timeout=5)
        port_rl = free_port()
        base_rl = f"http://127.0.0.1:{port_rl}"
        srv = start_server(
            data, port_rl, None, idp,
            key_bindings=f"sub:alice-sub={alice_kid},sub:bob-sub={bob_kid}",
            extra_args=["--auth-rate-limit", "3", "--admin-rate-limit", "4"],
        )
        # Without --trust-proxy, X-Forwarded-For / X-Real-IP MUST be ignored (4th request hits 429)
        for idx_rl in range(3):
            st_r, _, _ = req_raw(
                op_no_redir, f"{base_rl}/auth/login",
                headers={"X-Real-IP": f"203.0.113.{idx_rl + 1}"},
            )
            assert st_r in (302, 307), (idx_rl, st_r)
        st_429, hdrs_429, _ = req_raw(
            op_no_redir, f"{base_rl}/auth/login",
            headers={"X-Real-IP": "203.0.113.99"},
        )
        assert st_429 == 429 and int(hdrs_429.get("retry-after", "0")) >= 1, (st_429, hdrs_429)

        # With --trust-proxy enabled from loopback, distinct X-Real-IP clients get isolated buckets
        srv.terminate()
        srv.wait(timeout=5)
        port_rl2 = free_port()
        base_rl2 = f"http://127.0.0.1:{port_rl2}"
        srv = start_server(
            data, port_rl2, None, idp,
            key_bindings=f"sub:alice-sub={alice_kid},sub:bob-sub={bob_kid}",
            extra_args=["--trust-proxy", "--auth-rate-limit", "2"],
        )
        for _ in range(2):
            st_a, _, _ = req_raw(op_no_redir, f"{base_rl2}/auth/login", headers={"X-Real-IP": "198.51.100.1"})
            assert st_a in (302, 307), st_a
        st_a3, _, _ = req_raw(op_no_redir, f"{base_rl2}/auth/login", headers={"X-Real-IP": "198.51.100.1"})
        assert st_a3 == 429, st_a3
        st_b1, _, _ = req_raw(op_no_redir, f"{base_rl2}/auth/login", headers={"X-Real-IP": "198.51.100.2"})
        assert st_b1 in (302, 307), st_b1

        # 14f. /healthz, healthcheck CLI, --trusted-proxies CIDR allowlist, --max-tmp-bytes quota, and SIGTERM cleanup
        st_hz, _, hz_body = req_raw(op_no_redir, f"{base_rl2}/healthz")
        assert st_hz == 200 and json.loads(hz_body) == {"status": "ok"}, (st_hz, hz_body)
        r_hc = run([str(SRV), "healthcheck", "--url", f"{base_rl2}/healthz"])
        assert r_hc.returncode == 0

        # Restart with strict --trusted-proxies (excluding 127.0.0.1) and tiny --max-tmp-bytes=512
        srv.terminate()
        srv.wait(timeout=5)
        port_p = free_port()
        base_p = f"http://127.0.0.1:{port_p}"
        srv = start_server(
            data, port_p, None, idp,
            key_bindings=f"sub:alice-sub={alice_kid},sub:bob-sub={bob_kid}",
            extra_args=["--trust-proxy", "--trusted-proxies", "10.0.0.4/32,10.0.0.5/32", "--max-tmp-bytes", "512"],
        )
        # Login via OIDC and attempt uploading a 2 KiB bundle -> MUST hit 413/507 due to 512B tmp quota
        idp.next_user = {"sub": "alice-sub", "preferred_username": "alice", "email": "alice@example.com", "groups": ["packsync-maintainers"]}
        _, op_p = make_opener()
        oidc_login(op_p, base_p)
        st_me, _, me_p = req_raw(op_p, f"{base_p}/api/admin/me")
        assert st_me == 200
        csrf_p = json.loads(me_p)["csrf_token"]
        st_tmp, _, tmp_err = req_raw(
            op_p, f"{base_p}/api/admin/bundle/preview", method="POST",
            data=b"Z" * 2048,
            headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": csrf_p},
        )
        assert st_tmp in (413, 507), (st_tmp, tmp_err)

        # 14g. Expired/revoked CLI token retention & per-user pagination + SSE live updates + clean SIGTERM with open SSE
        print("[14g] Testing expired CLI token pagination & SSE live event stream...")
        st_exp, _, exp_b = req_raw(op_p, f"{base_p}/api/admin/tokens/expired?user=bob&page=1&per_page=1")
        assert st_exp == 200, (st_exp, exp_b)
        exp_data = json.loads(exp_b)
        assert exp_data["selected_user"] == "bob", exp_data
        assert exp_data["total"] >= 1 and len(exp_data["items"]) == 1, exp_data
        assert exp_data["items"][0]["status"] == "revoked", exp_data
        assert any(u["user"] == "bob" and u["count"] >= 1 for u in exp_data["users"]), exp_data

        # Mint a fresh token to test CLI scoping on /tokens/expired and /events, plus live SSE delivery
        sse_events = []
        sse_ready = threading.Event()
        sse_done = threading.Event()
        cookie_hdr = ""
        # Extract cookie header directly from op_p's HTTPCookieProcessor
        for h in op_p.handlers:
            if isinstance(h, urllib.request.HTTPCookieProcessor):
                cookie_hdr = "; ".join(f"{c.name}={c.value}" for c in h.cookiejar)
                break

        def sse_reader():
            req = urllib.request.Request(f"{base_p}/api/admin/events", headers={"Cookie": cookie_hdr})
            try:
                with urllib.request.urlopen(req, timeout=15) as resp:
                    assert resp.status == 200
                    assert resp.headers.get("X-Accel-Buffering") == "no"
                    ev_name = None
                    for raw_line in resp:
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if line.startswith("event:"):
                            ev_name = line.split(":", 1)[1].strip()
                        elif line.startswith("data:"):
                            payload = line.split(":", 1)[1].strip()
                            sse_events.append((ev_name, payload))
                            if ev_name == "ready":
                                sse_ready.set()
            except Exception:
                pass
            finally:
                sse_done.set()

        t_sse = threading.Thread(target=sse_reader, daemon=True)
        t_sse.start()
        assert sse_ready.wait(timeout=5), f"SSE did not emit ready event: {sse_events}"

        st_mt, _, mt_b = req_raw(
            op_p, f"{base_p}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "sse-test-tok", "ttl_mins": 10}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
        )
        assert st_mt == 200, (st_mt, mt_b)
        mt_res = json.loads(mt_b)
        mt_raw, mt_id = mt_res["token"], mt_res["info"]["id"]

        # CLI token must be FORBIDDEN on /tokens/expired and /events
        for forbidden_ep in ("/api/admin/tokens/expired", "/api/admin/events"):
            st_f, _, _ = req_raw(
                op_no_redir, f"{base_p}{forbidden_ep}",
                headers={"Authorization": f"Bearer {mt_raw}"},
            )
            assert st_f == 403, f"Expected 403 for CLI token on {forbidden_ep}, got {st_f}"

        # Revoke the token and verify it shows up in Alice's expired/revoked history AND SSE received token events
        st_rv, _, _ = req_raw(
            op_p, f"{base_p}/api/admin/tokens/{mt_id}", method="DELETE",
            headers={"X-CSRF-Token": csrf_p},
        )
        assert st_rv == 200
        deadline = time.time() + 5
        while time.time() < deadline:
            if any(ev == "update" and '"kind":"tokens"' in data_s for ev, data_s in sse_events):
                break
            time.sleep(0.05)
        assert any(ev == "update" and '"kind":"tokens"' in data_s for ev, data_s in sse_events), f"Missing tokens SSE update: {sse_events}"

        st_exp_a, _, exp_a_b = req_raw(op_p, f"{base_p}/api/admin/tokens/expired?user=alice&page=1&per_page=10")
        assert st_exp_a == 200
        exp_a = json.loads(exp_a_b)
        assert any(it["id"] == mt_id and it["status"] == "revoked" for it in exp_a["items"]), exp_a

        # 14h. Scoped CLI tokens: pack-publish (default) blocked on client/trust proposals;
        #      client-release allowed on kind="client" only; trust-admin allowed on root/keys/client.
        print("[14h] Testing scoped CLI push tokens (pack-publish vs client-release vs trust-admin)...")
        def mint_scoped(scope_name):
            st_m, _, body_m = req_raw(
                op_p, f"{base_p}/api/admin/tokens", method="POST",
                data=json.dumps({"label": f"scope-{scope_name}", "ttl_mins": 10, "scope": scope_name}).encode(),
                headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
            )
            assert st_m == 200, (st_m, body_m)
            j = json.loads(body_m)
            assert j["info"]["scope"] == scope_name, j
            return j["token"]

        tok_pack = mint_scoped("pack-publish")
        tok_client = mint_scoped("client-release")
        tok_trust = mint_scoped("trust-admin")

        # Invalid scope rejected with 400
        st_bad_sc, _, _ = req_raw(
            op_p, f"{base_p}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "bad", "ttl_mins": 10, "scope": "superadmin"}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
        )
        assert st_bad_sc == 400, st_bad_sc

        dummy_client_prop = json.dumps({
            "format": "packsync-proposal-v1", "kind": "client", "ctx": "packsync-client-v1",
            "envelope": {"format": "packsync-signed-v1", "payload_b64": "e30=", "signatures": []},
        }).encode()
        dummy_keys_prop = json.dumps({
            "format": "packsync-proposal-v1", "kind": "keys", "ctx": "packsync-keys-v1",
            "envelope": {"format": "packsync-signed-v1", "payload_b64": "e30=", "signatures": []},
        }).encode()

        # pack-publish token MUST get 403 on /api/admin/client/proposal/preview
        st_pp, _, _ = req_raw(
            op_no_redir, f"{base_p}/api/admin/client/proposal/preview", method="POST",
            data=dummy_client_prop,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_pack}"},
        )
        assert st_pp == 403, f"pack-publish must be 403 on proposal preview, got {st_pp}"

        # client-release token MUST get 403 on kind="keys", and pass auth (400 validation) on kind="client"
        st_cr_k, _, _ = req_raw(
            op_no_redir, f"{base_p}/api/admin/client/proposal/preview", method="POST",
            data=dummy_keys_prop,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_client}"},
        )
        assert st_cr_k == 403, f"client-release must be 403 on keys proposal, got {st_cr_k}"
        st_cr_c, _, _ = req_raw(
            op_no_redir, f"{base_p}/api/admin/client/proposal/preview", method="POST",
            data=dummy_client_prop,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_client}"},
        )
        assert st_cr_c == 400, f"client-release should pass auth on client proposal (400 payload err), got {st_cr_c}"

        # trust-admin token passes auth (400 validation) on kind="keys", and MUST get 403 on /api/admin/publish
        st_ta_k, _, _ = req_raw(
            op_no_redir, f"{base_p}/api/admin/client/proposal/preview", method="POST",
            data=dummy_keys_prop,
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_trust}"},
        )
        assert st_ta_k == 400, f"trust-admin should pass auth on keys proposal, got {st_ta_k}"
        st_ta_pub, _, _ = req_raw(
            op_no_redir, f"{base_p}/api/admin/publish", method="POST",
            data=b"{}",
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_trust}"},
        )
        assert st_ta_pub == 403, f"trust-admin must be 403 on /api/admin/publish, got {st_ta_pub}"


        # ------------------------------------------------------------------
        # 14i. Signed keys.json principals, Root-rotation invalidation, cosign --push recovery,
        #      and non-fatal warning on rotated-out PACKSYNC_KEY_BINDINGS at restart
        # ------------------------------------------------------------------
        print("[14i] Testing streamed proposal quota, signed principals, Root-rotation invalidation, cosign --push recovery & rotated binding warning...")
        # Confirm streamed proposal upload honors --max-tmp-bytes=512 (no unbounded RAM buffering)
        st_pq, _, b_pq = req_raw(
            op_p, f"{base_p}/api/admin/client/proposal/preview", method="POST",
            data=b"{" + b" " * 1024 + b"}",
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
        )
        assert st_pq in (413, 507), (st_pq, b_pq)

        # Restart with standard tmp quota on clean data_p for full Root/Keyset/Principal lifecycle tests
        srv.terminate()
        srv.wait(timeout=5)
        data_p = tmp / "data_p"
        port_p = free_port()
        base_p = f"http://127.0.0.1:{port_p}"
        srv = start_server(
            data_p, port_p, None, idp,
            key_bindings=f"sub:alice-sub={alice_kid},sub:bob-sub={bob_kid}",
        )
        idp.next_user = {"sub": "alice-sub", "preferred_username": "alice", "email": "alice@example.com", "groups": ["packsync-maintainers"]}
        _, op_p = make_opener()
        oidc_login(op_p, base_p)
        st_me0, _, me_p0 = req_raw(op_p, f"{base_p}/api/admin/me")
        assert st_me0 == 200
        csrf_p = json.loads(me_p0)["csrf_token"]
        st_mt2, _, b_mt2 = req_raw(
            op_p, f"{base_p}/api/admin/tokens", method="POST",
            data=json.dumps({"label": "trust-recovery", "ttl_mins": 10, "scope": "trust-admin"}).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
        )
        assert st_mt2 == 200, (st_mt2, b_mt2)
        tok_trust = json.loads(b_mt2)["token"]

        alice_pub_single = pub_alice
        bob_pub_single = pub_bob

        r1_sk = tmp / "r1.key"
        r1_pk = tmp / "r1.pub.json"
        r2_sk = tmp / "r2.key"
        r2_pk = tmp / "r2.pub.json"
        r3_sk = tmp / "r3.key"
        r3_pk = tmp / "r3.pub.json"
        for sk, pk, lbl in [(r1_sk, r1_pk, "root-1"), (r2_sk, r2_pk, "root-2"), (r3_sk, r3_pk, "root-3")]:
            run([str(SRV), "keygen", "--out", str(sk), "--pub-out", str(pk), "--label", lbl, "--passphrase-env", "PACKSYNC_TEST_PASS"])

        r1_prop = tmp / "r1.psproposal"
        r1_raw = tmp / "pinned-root-v1.json"
        run([
            str(SRV), "root", "init",
            "--origin", base_p,
            "--threshold", "1",
            "--pub-key", str(r1_pk),
            "--key", str(r1_sk),
            "-o", str(r1_prop),
            "--raw-out", str(r1_raw),
            "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        # Apply Root v1 via OIDC UI session (streamed proposal endpoint)
        st_r1, _, body_r1 = req_raw(
            op_p, f"{base_p}/api/admin/client/proposal/apply", method="POST",
            data=r1_prop.read_bytes(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
        )
        assert st_r1 == 200, (st_r1, body_r1)

        # Commit keys.json rev 1 with signed `--principal sub:alice-sub` for Alice's key
        ks1_prop = tmp / "ks1-principals.psproposal"
        run([
            str(SRV), "keyset", "propose",
            "--origin", base_p,
            "--add", str(alice_pub_single),
            "--principal", "sub:alice-sub",
            "--roles", "client,pack,index",
            "--client-threshold", "1", "--pack-threshold", "1", "--index-threshold", "1",
            "--expires-days", "30",
            "--key", str(r1_sk),
            "-o", str(ks1_prop),
            "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        st_k1, _, body_k1 = req_raw(
            op_p, f"{base_p}/api/admin/client/proposal/apply", method="POST",
            data=ks1_prop.read_bytes(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
        )
        assert st_k1 == 200, (st_k1, body_k1)

        # /api/admin/me and /api/admin/status must reflect signed principals from keys.json
        st_me, _, body_me = req_raw(op_p, f"{base_p}/api/admin/me")
        assert st_me == 200
        me_j = json.loads(body_me)
        assert me_j["bound_key_id"] == alice_kid, me_j
        assert alice_kid in me_j["bound_key_ids"], me_j
        st_st, _, body_st = req_raw(op_p, f"{base_p}/api/admin/status")
        assert st_st == 200
        st_j = json.loads(body_st)
        assert st_j["dynamic_keys_active"] is True, st_j
        assert st_j["signed_principals_active"] is True, st_j

        # Seed local trust cache so cosign --push can operate with full verification
        tcache_p = tmp / "trust-cache-oidc"
        run([
            str(SRV), "trust", "init",
            "--server", base_p,
            "--root-keys", str(r1_raw),
            "--trust-cache", str(tcache_p),
            "--insecure-dev",
        ])

        # Emergency Root rotation: replace r1 completely with r2 (so keys.json rev 1 is NO LONGER valid under Root v2!)
        r2_prop = tmp / "r2-rotate.psproposal"
        run([
            str(SRV), "root", "propose",
            "--server", base_p,
            "--trust-cache", str(tcache_p),
            "--replace-key", json.loads(r1_pk.read_text())["keys"][0]["key_id"],
            "--with", str(r2_pk),
            "--key", str(r1_sk),
            "--extra-key", str(r2_sk),
            "-o", str(r2_prop),
            "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        st_r2, _, body_r2 = req_raw(
            op_p, f"{base_p}/api/admin/client/proposal/apply", method="POST",
            data=r2_prop.read_bytes(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf_p},
        )
        assert st_r2 == 200, (st_r2, body_r2)

        # Server MUST have immediately invalidated in-memory keys (no stale keyset or static fallback!)
        st_st2, _, body_st2 = req_raw(op_p, f"{base_p}/api/admin/status")
        assert st_st2 == 200
        st_j2 = json.loads(body_st2)
        assert st_j2["dynamic_keys_active"] is False, st_j2
        assert st_j2["trusted_keys"] == [], f"expected cleared trusted_keys after Root rotation, got {st_j2['trusted_keys']}"

        # Recover via explicit --revision 2 + cosign --push (using trust-admin token) without deadlocking!
        ks2_prop = tmp / "ks2-recover.psproposal"
        run([
            str(SRV), "keyset", "propose",
            "--origin", base_p,
            "--revision", "2",
            "--add", str(bob_pub_single),
            "--principal", "sub:bob-sub",
            "--roles", "client,pack,index",
            "--client-threshold", "1", "--pack-threshold", "1", "--index-threshold", "1",
            "--expires-days", "30",
            "--key", str(r3_sk),
            "-o", str(ks2_prop),
            "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        run([
            str(SRV), "cosign", str(ks2_prop),
            "--key", str(r2_sk),
            "--push",
            "--server", base_p,
            "--trust-cache", str(tcache_p),
            "--token", tok_trust,
            "--yes",
            "--insecure-dev",
            "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        st_st3, _, body_st3 = req_raw(op_p, f"{base_p}/api/admin/status")
        assert st_st3 == 200
        st_j3 = json.loads(body_st3)
        assert st_j3["dynamic_keys_active"] is True, st_j3
        assert [k["key_id"] for k in st_j3["trusted_keys"]] == [bob_kid], st_j3

        # /api/admin/client/status returns principals to OIDC UI sessions, but redacts them for CLI tokens
        st_cs_ui, _, body_cs_ui = req_raw(op_p, f"{base_p}/api/admin/client/status")
        assert st_cs_ui == 200, (st_cs_ui, body_cs_ui)
        cs_ui = json.loads(body_cs_ui)
        assert cs_ui["keys"]["keys"][0].get("principals") == ["sub:bob-sub"], cs_ui
        st_cs_cli, _, body_cs_cli = req_raw(
            op_anon, f"{base_p}/api/admin/client/status",
            headers={"Authorization": f"Bearer {tok_trust}"},
        )
        assert st_cs_cli == 200, (st_cs_cli, body_cs_cli)
        cs_cli = json.loads(body_cs_cli)
        assert "principals" not in cs_cli["keys"]["keys"][0], f"CLI token should not receive principals: {cs_cli}" 

        # Verify server starts cleanly with a WARNING (not crash) when legacy PACKSYNC_KEY_BINDINGS references rotated-out alice_kid
        rotated_port = free_port()
        rot_proc = subprocess.Popen(
            [
                str(SRV), "serve",
                "--data", str(data_p),
                "--listen", f"127.0.0.1:{rotated_port}",
                "--public-url", base_p,
                "--root-keys", str(r1_raw),
                "--oidc-issuer", idp.issuer,
                "--oidc-client-id", "packsync-test-client",
                "--oidc-client-secret", "super-secret-client-secret",
                "--oidc-required-group", "packsync-maintainers",
                "--session-secret", "0123456789abcdef0123456789abcdef",
                "--key-bindings", f"sub:alice-sub={alice_kid}",
                "--insecure-dev",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            deadline = time.time() + 10.0
            ready = False
            while time.time() < deadline:
                if rot_proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", rotated_port), timeout=0.5):
                        ready = True
                        break
                except OSError:
                    time.sleep(0.1)
            assert ready, f"server with rotated PACKSYNC_KEY_BINDINGS failed to start (rc={rot_proc.poll()})"
        finally:
            rot_proc.terminate()
            _, rot_err = rot_proc.communicate(timeout=5)
        assert "WARNING: PACKSYNC_KEY_BINDINGS bound key_id" in rot_err, rot_err

        # Unsolicited OAuth error callback without valid tx cookie must NOT pollute publish.log
        audit_log_p = data / "publish.log"
        before_audit_lines = len(audit_log_p.read_text(encoding="utf-8").splitlines()) if audit_log_p.is_file() else 0
        st_unsol, _, _ = req_raw(op_anon, f"{base_p}/auth/callback?error=access_denied&state=forged")
        assert st_unsol == 403, st_unsol
        time.sleep(0.2)
        after_audit_lines = len(audit_log_p.read_text(encoding="utf-8").splitlines()) if audit_log_p.is_file() else 0
        assert after_audit_lines == before_audit_lines, (
            f"unsolicited OAuth error callback polluted publish.log ({before_audit_lines} -> {after_audit_lines})"
        )

        # Revoking/logging out the session MUST immediately close an open /api/admin/events SSE stream
        cookie_hdr_lo = ""
        for h in op_p.handlers:
            if isinstance(h, urllib.request.HTTPCookieProcessor):
                cookie_hdr_lo = "; ".join(f"{c.name}={c.value}" for c in h.cookiejar)
                break
        sse_lo_ready = threading.Event()
        sse_lo_done = threading.Event()
        def sse_logout_reader():
            req = urllib.request.Request(f"{base_p}/api/admin/events", headers={"Cookie": cookie_hdr_lo})
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    assert resp.status == 200
                    ev_name = None
                    for raw_line in resp:
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if line.startswith("event:"):
                            ev_name = line.split(":", 1)[1].strip()
                        elif line.startswith("data:") and ev_name == "ready":
                            sse_lo_ready.set()
            except Exception:
                pass
            finally:
                sse_lo_done.set()

        t_sse_lo = threading.Thread(target=sse_logout_reader, daemon=True)
        t_sse_lo.start()
        assert sse_lo_ready.wait(timeout=5), "SSE stream did not emit ready"
        assert not sse_lo_done.is_set(), "SSE stream closed prematurely before logout"
        st_lo, _, _ = req_raw(
            op_p, f"{base_p}/auth/logout", method="POST",
            headers={"X-CSRF-Token": csrf_p},
        )
        assert st_lo == 200, st_lo
        assert sse_lo_done.wait(timeout=4), "SSE stream did not close immediately after session logout"

        # Graceful SIGTERM cleans leftover files in data/tmp/ (even while an SSE stream is open!)
        stale_tmp = data_p / "tmp" / ".sigterm-leftover"
        stale_tmp.parent.mkdir(parents=True, exist_ok=True)
        stale_tmp.write_bytes(b"cleanup-me")
        srv.terminate()
        rc_term = srv.wait(timeout=5)
        assert rc_term == 0, f"expected clean exit 0 on SIGTERM, got {rc_term}"
        assert not stale_tmp.exists(), "graceful SIGTERM must remove leftover data/tmp files"
        srv = None

        print("\nALL 14 OIDC + ADMIN UI + PACK BUILDER + FTS5 + KEY MGMT + SECURITY REGRESSION TESTS PASSED!")
    finally:
        if srv is not None:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
        idp.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
