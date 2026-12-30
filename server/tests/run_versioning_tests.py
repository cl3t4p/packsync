#!/usr/bin/env python3
"""End-to-end tests for Git-like pack versioning, branches-as-variants, live restore/undo, 3-way merge, and GC retention."""
import json
import os
import shutil
import sys
import tempfile
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_oidc_admin_tests as base_tests

REPO = base_tests.REPO
SRV = base_tests.SRV
JAR = base_tests.JAR


def api_json(opener, method, url, body=None, csrf=None, bearer=None, expected=None):
    headers = {}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    st, _, raw = base_tests.req_raw(opener, url, method=method, data=data, headers=headers)
    parsed = json.loads(raw.decode("utf-8")) if raw else {}
    if expected is not None:
        assert st == expected, f"Expected HTTP {expected} for {method} {url}, got {st}: {parsed}"
    return st, parsed


def sync_java(manifest_url: str, game_dir: Path, pinned_root: Path):
    r = base_tests.run([
        "java",
        f"-Dpacksync.root={pinned_root}",
        "-Dpacksync.insecureDev=true",
        "-jar", str(JAR),
        "sync",
        manifest_url,
        str(game_dir),
    ])
    assert "0 failed" in r.stdout, r.stdout + "\n" + r.stderr
    return r


def main():
    tmp = Path(tempfile.mkdtemp(prefix="packsync-versioning-"))
    base_tests.KNOWN_REVS_PATH = tmp / "known-revisions.json"
    base_tests.TRUST_CACHE_PATH = tmp / "trust-cache"
    base_tests.XDG_CACHE_PATH = tmp / "xdg-cache"
    idp = base_tests.MockAuthentikIdP(tmp)
    srv = None

    try:
        print("[1] Bootstrapping TUF-lite Root, operational key, and OIDC server...")
        root_sk = tmp / "root.key"
        root_pk = tmp / "root.pub.json"
        op_sk = tmp / "alice.key"
        op_pk = tmp / "alice.pub.json"
        base_tests.run([str(SRV), "keygen", "--out", str(root_sk), "--pub-out", str(root_pk),
                        "--label", "root", "--passphrase-env", "PACKSYNC_TEST_PASS"])
        base_tests.run([str(SRV), "keygen", "--out", str(op_sk), "--pub-out", str(op_pk),
                        "--label", "alice", "--passphrase-env", "PACKSYNC_TEST_PASS"])

        data = tmp / "data"
        port = base_tests.free_port()
        base = f"http://127.0.0.1:{port}"
        pinned_root = tmp / "packsync-root.json"
        root_prop = tmp / "root-v1.psproposal"
        base_tests.run([
            str(SRV), "root", "init",
            "--origin", base, "--threshold", "1",
            "--pub-key", str(root_pk), "--key", str(root_sk),
            "-o", str(root_prop), "--raw-out", str(pinned_root),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        (data / "client" / "root").mkdir(parents=True, exist_ok=True)
        shutil.copy2(pinned_root, data / "client" / "root" / "1.json")
        ks_prop = tmp / "keys-rev1.psproposal"
        base_tests.run([
            str(SRV), "keyset", "propose",
            "--origin", base, "--revision", "1",
            "--add", str(op_pk), "--roles", "client,pack,index",
            "--client-threshold", "1", "--pack-threshold", "1", "--index-threshold", "1",
            "--key", str(root_sk), "-o", str(ks_prop),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        (data / "client" / "keys.json").write_text(json.dumps(json.loads(ks_prop.read_text())["envelope"], indent=2))

        # Pre-publish rev 1 directly on disk BEFORE starting server (simulating pomni starting at an existing rev!)
        src_v1 = tmp / "src_v1" / "foggia"
        (src_v1 / "mods").mkdir(parents=True)
        (src_v1 / "mods" / "alpha-1.0.jar").write_bytes(b"alpha-jar-v1-content")
        (src_v1 / "pack.json").write_text(json.dumps({
            "name": "foggia",
            "minecraft": "1.20.1",
            "loader": "forge 47.4.0",
            "description": "Foggia rev 1",
            "include": ["mods"],
            "clean": ["mods"],
            "variants": {"full": {}},
        }))
        # Publish rev 1, then remove SQLite db to simulate upgrading an existing pomni deployment with zero history rows!
        base_tests.run([
            str(SRV), "publish", str(src_v1),
            "--data", str(data), "--base-url", base,
            "--key", str(op_sk), "--root-keys", str(pinned_root),
            "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS",
        ])
        for db_f in [data / ".packsync.db", data / ".packsync.db-wal", data / ".packsync.db-shm"]:
            if db_f.exists():
                db_f.unlink()

        srv = base_tests.start_server(data, port, pinned_root, idp)
        base_tests.run([str(SRV), "trust", "init", "--server", base, "--root-keys", str(pinned_root), "--insecure-dev"])

        # Login as Alice via OIDC
        _, op = base_tests.make_opener()
        st, hdrs, _ = base_tests.oidc_login(op, base)
        assert st in (302, 307) and hdrs["location"] == "/admin"
        _, me = api_json(op, "GET", f"{base}/api/admin/me", expected=200)
        csrf = me["csrf_token"]

        # Mint a pack-publish CLI token
        _, tok_resp = api_json(op, "POST", f"{base}/api/admin/tokens",
                               {"label": "test-push", "ttl_mins": 15, "scope": "pack-publish"},
                               csrf=csrf, expected=200)
        push_token = tok_resp["token"]

        print("[2] Checking startup auto-seeding + auth/CSRF/CLI-token security on /api/admin/history/*...")
        # Unauthenticated -> 401
        _, op_anon = base_tests.make_opener()
        api_json(op_anon, "GET", f"{base}/api/admin/history", expected=401)
        # CLI pack-publish token -> 403 on history endpoints
        api_json(op_anon, "GET", f"{base}/api/admin/history", bearer=push_token, expected=403)
        # Missing CSRF on mutation -> 403
        api_json(op, "POST", f"{base}/api/admin/history/foggia/branches", {"name": "nope"}, expected=403)

        # Auto-seeded rev 1 commit should exist immediately on `main`!
        _, hpacks = api_json(op, "GET", f"{base}/api/admin/history", expected=200)
        assert len(hpacks["packs"]) == 1 and hpacks["packs"][0]["pack"] == "foggia"
        assert hpacks["packs"][0]["main_published_rev"] == 1
        _, log1 = api_json(op, "GET", f"{base}/api/admin/history/foggia/log?ref=main", expected=200)
        assert len(log1["commits"]) == 1 and log1["commits"][0]["kind"] == "seed"
        rev1_cid = log1["commits"][0]["commit_id"]

        print("[3] Pushing live rev 2 via CLI and verifying `main` advances + diff works...")
        src_v2 = tmp / "src_v2" / "foggia"
        (src_v2 / "mods").mkdir(parents=True)
        (src_v2 / "mods" / "alpha-2.0.jar").write_bytes(b"alpha-jar-v2-content")
        (src_v2 / "mods" / "extra-1.0.jar").write_bytes(b"extra-jar-v1-content")
        (src_v2 / "pack.json").write_text(json.dumps({
            "name": "foggia",
            "minecraft": "1.20.1",
            "loader": "forge 47.4.0",
            "description": "Foggia rev 2",
            "include": ["mods"],
            "clean": ["mods"],
            "variants": {"full": {}},
        }))
        base_tests.run(
            [str(SRV), "push", str(src_v2), "--server", base, "--key", str(op_sk),
             "--token-env", "PUSH_TOK", "--insecure-dev", "--passphrase-env", "PACKSYNC_TEST_PASS"],
            env={"PUSH_TOK": push_token},
        )
        _, log2 = api_json(op, "GET", f"{base}/api/admin/history/foggia/log?ref=main", expected=200)
        assert len(log2["commits"]) == 2
        assert log2["commits"][0]["published_rev"] == 2
        rev2_cid = log2["commits"][0]["commit_id"]

        _, diff12 = api_json(op, "GET", f"{base}/api/admin/history/foggia/diff?from={rev1_cid}&to={rev2_cid}", expected=200)
        assert diff12["has_changes"] is True
        assert len(diff12["base_files"]["replaced"]) == 1  # alpha-1.0 -> alpha-2.0
        assert len(diff12["base_files"]["added"]) == 1     # extra-1.0

        # Sync unmodified Java client to live rev 2
        game_dir = tmp / "game_main"
        sync_java(f"{base}/packs/foggia/full/manifest.json", game_dir, pinned_root)
        assert (game_dir / "mods" / "alpha-2.0.jar").is_file()
        assert (game_dir / "mods" / "extra-1.0.jar").is_file()

        print("[4] Testing live Restore (rev 1 -> monotonic rev 3) & Undo Restore (rev 2 -> rev 4) with unmodified Java client...")
        def sign_and_push_proposal(proposal_obj, filename="prop.psunsigned", allow_index_changes=False):
            pf = tmp / filename
            pf.write_text(json.dumps(proposal_obj, indent=2))
            cmd = [
                str(SRV), "sign", str(pf), "--server", base, "--key", str(op_sk),
                "--push", "--token-env", "PUSH_TOK", "--yes", "--insecure-dev",
                "--passphrase-env", "PACKSYNC_TEST_PASS",
            ]
            if allow_index_changes:
                cmd.append("--allow-index-changes")
            base_tests.run(cmd, env={"PUSH_TOK": push_token})

        _, exp_restore = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-restore",
            {"target": "rev:1", "message": "Rollback to rev 1"},
            csrf=csrf, expected=200,
        )
        assert exp_restore["proposal"]["manifests"][0]["payload"]["revision"] == 3
        sign_and_push_proposal(exp_restore["proposal"], "restore-rev1.psunsigned")

        # Unmodified Java client syncs rev 3 seamlessly (no rollback error!) and now has alpha-1.0.jar only!
        sync_java(f"{base}/packs/foggia/full/manifest.json", game_dir, pinned_root)
        assert (game_dir / "mods" / "alpha-1.0.jar").is_file()
        assert not (game_dir / "mods" / "alpha-2.0.jar").exists()
        assert not (game_dir / "mods" / "extra-1.0.jar").exists()

        _, log3 = api_json(op, "GET", f"{base}/api/admin/history/foggia/log?ref=main", expected=200)
        assert log3["commits"][0]["kind"] == "restore"
        assert log3["commits"][0]["restored_from"] == rev1_cid
        assert log3["commits"][0]["parent_id"] == rev2_cid

        # Undo the restore by restoring parent (rev2_cid) -> produces rev 4!
        _, exp_undo = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-restore",
            {"target": rev2_cid, "message": "Undo restore"},
            csrf=csrf, expected=200,
        )
        assert exp_undo["proposal"]["manifests"][0]["payload"]["revision"] == 4
        sign_and_push_proposal(exp_undo["proposal"], "undo-restore.psunsigned")
        sync_java(f"{base}/packs/foggia/full/manifest.json", game_dir, pinned_root)
        assert (game_dir / "mods" / "alpha-2.0.jar").is_file()
        assert (game_dir / "mods" / "extra-1.0.jar").is_file()

        print("[5] Creating branch `beta`, uploading private staged mod, publishing branch as live variant `foggia/beta` & syncing Java client...")
        api_json(op, "POST", f"{base}/api/admin/history/foggia/branches",
                 {"name": "beta", "from": "main"}, csrf=csrf, expected=200)

        # Upload a custom beta mod via Pack Builder upload API (lands in private draft-blobs/)
        up_url = f"{base}/api/admin/drafts/upload?path={urllib.parse.quote('mods/beta-only-1.0.jar')}"
        st_u, _, raw_u = base_tests.req_raw(
            op, up_url, method="POST", data=b"beta-only-jar-bytes",
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/octet-stream"},
        )
        assert st_u == 200, (st_u, raw_u)
        beta_file = json.loads(raw_u.decode())

        # Checkout `beta` draft, add beta_file, commit snapshot onto `beta`
        _, chk = api_json(op, "POST", f"{base}/api/admin/history/foggia/checkout-draft",
                          {"target": "beta", "save_draft": False}, csrf=csrf, expected=200)
        beta_draft = chk["draft"]
        beta_draft["files"].append(beta_file)
        _, beta_commit = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/commit",
            {"branch": "beta", "draft": beta_draft, "message": "Add beta-only mod"},
            csrf=csrf, expected=200,
        )
        assert beta_commit["file_count"] == 3

        # Confirm beta blob is STILL private (404 on public /files/<sha>) before publishing!
        st_priv, _, _ = base_tests.req_raw(op_anon, f"{base}/files/{beta_file['sha256']}")
        assert st_priv == 404, f"Unpublished branch blob leaked publicly: HTTP {st_priv}"

        # Publish branch `beta` as live variant `beta`!
        _, exp_var = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-variant",
            {"source": "beta", "target_variant": "beta"},
            csrf=csrf, expected=200,
        )
        sign_and_push_proposal(exp_var["proposal"], "beta-variant.psunsigned")

        # Unmodified Java client syncs `/packs/foggia/beta/manifest.json` cleanly!
        game_beta = tmp / "game_beta"
        sync_java(f"{base}/packs/foggia/beta/manifest.json", game_beta, pinned_root)
        assert (game_beta / "mods" / "beta-only-1.0.jar").is_file()
        assert (game_beta / "mods" / "alpha-2.0.jar").is_file()

        # Verify branch ref is tagged with `published_variant == "beta"` AND still ahead of `main` (not merged!)
        _, refs = api_json(op, "GET", f"{base}/api/admin/history/foggia/refs", expected=200)
        beta_ref = next(b for b in refs["branches"] if b["name"] == "beta")
        assert beta_ref["published_variant"] == "beta"
        assert beta_ref["ahead_of_main"] == 1, f"side-variant publish must not poison DAG: {beta_ref}"

        _, log_after_var = api_json(op, "GET", f"{base}/api/admin/history/foggia/log?ref=main", expected=200)
        assert log_after_var["commits"][0]["kind"] == "publish"
        assert log_after_var["commits"][0]["second_parent_id"] is None
        assert log_after_var["commits"][0]["diff_stats"]["variants_changed"] >= 1

        # Retire `beta` via CLI `history export-remove-variant`, then re-publish `beta` -> monotonic rev 2!
        rem_cli_out = tmp / "cli-remove-beta.psunsigned"
        base_tests.run([
            str(SRV), "history", "export-remove-variant", "foggia",
            "--variant", "beta", "--data", str(data), "--base-url", base,
            "--out", str(rem_cli_out), "--insecure-dev",
        ])
        sign_and_push_proposal(json.loads(rem_cli_out.read_text()), "cli-remove-beta.psunsigned")
        _, exp_var2 = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-variant",
            {"source": "beta", "target_variant": "beta"},
            csrf=csrf, expected=200,
        )
        assert exp_var2["proposal"]["manifests"][0]["payload"]["revision"] == 2, exp_var2
        sign_and_push_proposal(exp_var2["proposal"], "beta-variant-rev2.psunsigned")
        # Unmodified Java client that already synced rev 1 MUST sync re-published rev 2 with zero anti-rollback error!
        sync_java(f"{base}/packs/foggia/beta/manifest.json", game_beta, pinned_root)

        # Side-variant publish of a feature branch followed by promoting/merging it to `main` MUST keep its mods!
        api_json(op, "POST", f"{base}/api/admin/history/foggia/branches",
                 {"name": "feat", "from": "main"}, csrf=csrf, expected=200)
        up_feat_url = f"{base}/api/admin/drafts/upload?path={urllib.parse.quote('mods/feat-1.0.jar')}"
        st_uf, _, raw_uf = base_tests.req_raw(
            op, up_feat_url, method="POST", data=b"feat-jar-bytes",
            headers={"X-CSRF-Token": csrf, "Content-Type": "application/octet-stream"},
        )
        assert st_uf == 200, (st_uf, raw_uf)
        feat_file = json.loads(raw_uf.decode())
        _, chk_feat = api_json(op, "POST", f"{base}/api/admin/history/foggia/checkout-draft",
                               {"target": "feat", "save_draft": False}, csrf=csrf, expected=200)
        feat_draft = chk_feat["draft"]
        feat_draft["files"].append(feat_file)
        api_json(op, "POST", f"{base}/api/admin/history/foggia/commit",
                 {"branch": "feat", "draft": feat_draft, "message": "Add feat mod"},
                 csrf=csrf, expected=200)
        _, exp_feat_var = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-variant",
            {"source": "feat", "target_variant": "feat"}, csrf=csrf, expected=200,
        )
        sign_and_push_proposal(exp_feat_var["proposal"], "feat-variant.psunsigned")
        _, exp_feat_merge = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-merge",
            {"source": "feat", "three_way": True, "strategy": "fail"}, csrf=csrf, expected=200,
        )
        sign_and_push_proposal(exp_feat_merge["proposal"], "feat-merge-main.psunsigned")
        sync_java(f"{base}/packs/foggia/full/manifest.json", game_dir, pinned_root)
        assert (game_dir / "mods" / "feat-1.0.jar").is_file(), "feat mod must arrive in main/full after side-variant publish + merge!"
        # Clean up `feat` variant & branch
        _, exp_rem_feat = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-remove-variant",
            {"variant": "feat"}, csrf=csrf, expected=200,
        )
        sign_and_push_proposal(exp_rem_feat["proposal"], "remove-feat.psunsigned")
        api_json(op, "DELETE", f"{base}/api/admin/history/foggia/branches/feat", csrf=csrf, expected=200)

        # Slash-containing branch names work on GET /commits/{*rev}, POST /commits/{*rev}/pin, and DELETE /branches/{*branch}
        api_json(op, "POST", f"{base}/api/admin/history/foggia/branches",
                 {"name": "feature/create-6.0", "from": "main"}, csrf=csrf, expected=200)
        _, slash_det = api_json(op, "GET", f"{base}/api/admin/history/foggia/commits/feature/create-6.0", expected=200)
        assert slash_det["commit"]["pack"] == "foggia"
        _, slash_pin = api_json(op, "POST", f"{base}/api/admin/history/foggia/commits/feature/create-6.0/pin",
                                {"pinned": True}, csrf=csrf, expected=200)
        assert slash_pin["pinned"] is True
        api_json(op, "POST", f"{base}/api/admin/history/foggia/commits/feature/create-6.0/pin",
                 {"pinned": False}, csrf=csrf, expected=200)
        api_json(op, "DELETE", f"{base}/api/admin/history/foggia/branches/feature/create-6.0",
                 csrf=csrf, expected=200)

        # Reserved ref names & branch/tag collisions rejected cleanly
        api_json(op, "POST", f"{base}/api/admin/history/foggia/branches",
                 {"name": "--all", "from": "main"}, csrf=csrf, expected=400)
        api_json(op, "POST", f"{base}/api/admin/history/foggia/tags",
                 {"name": "beta", "target": rev1_cid}, csrf=csrf, expected=400)

        print("[6] Testing branch restore, 3-way merge conflict (409) & resolution, tags, pin, and GC retention...")
        # Non-destructive restore on `beta` back to rev2_cid, then undo back to beta_commit
        _, br_res = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/restore",
            {"branch": "beta", "target": rev2_cid},
            csrf=csrf, expected=200,
        )
        assert br_res["commit"]["file_count"] == 2
        _, br_undo = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/restore",
            {"branch": "beta", "target": beta_commit["commit_id"]},
            csrf=csrf, expected=200,
        )
        assert br_undo["commit"]["file_count"] == 3

        # Create conflicting branch `alt` from rev2_cid changing description, while `beta` also changes description
        api_json(op, "POST", f"{base}/api/admin/history/foggia/branches",
                 {"name": "alt", "from": rev2_cid}, csrf=csrf, expected=200)
        alt_draft = json.loads(json.dumps(chk["draft"]))
        alt_draft["description"] = "Alt branch desc"
        api_json(op, "POST", f"{base}/api/admin/history/foggia/commit",
                 {"branch": "alt", "draft": alt_draft, "message": "Alt desc"}, csrf=csrf, expected=200)

        beta_draft2 = json.loads(json.dumps(beta_draft))
        beta_draft2["description"] = "Beta branch desc"
        api_json(op, "POST", f"{base}/api/admin/history/foggia/commit",
                 {"branch": "beta", "draft": beta_draft2, "message": "Beta desc"}, csrf=csrf, expected=200)

        # Merge `alt` into `beta` with strict strategy -> 409 conflict on description
        st_m, m_conf = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/merge",
            {"source": "alt", "target_branch": "beta", "strategy": "fail"},
            csrf=csrf, expected=409,
        )
        assert m_conf["merged"] is False and len(m_conf["conflicts"]) == 1

        # Resolve with `ours` -> 200 merged!
        _, m_ok = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/merge",
            {"source": "alt", "target_branch": "beta", "strategy": "ours"},
            csrf=csrf, expected=200,
        )
        assert m_ok["merged"] is True and m_ok["new_commit"] is not None

        # Retire live variant `beta`, delete branches `beta` and `alt`, tag rev1, pin rev2, test GC + verify!
        _, exp_rem_var = api_json(
            op, "POST", f"{base}/api/admin/history/foggia/export-remove-variant",
            {"variant": "beta"}, csrf=csrf, expected=200,
        )
        sign_and_push_proposal(exp_rem_var["proposal"], "remove-beta.psunsigned")
        api_json(op, "DELETE", f"{base}/api/admin/history/foggia/branches/beta", csrf=csrf, expected=200)
        api_json(op, "DELETE", f"{base}/api/admin/history/foggia/branches/alt", csrf=csrf, expected=200)

        api_json(op, "POST", f"{base}/api/admin/history/foggia/tags",
                 {"name": "v1-launch", "target": rev1_cid}, csrf=csrf, expected=200)
        api_json(op, "POST", f"{base}/api/admin/history/foggia/commits/{rev2_cid}/pin",
                 {"pinned": True}, csrf=csrf, expected=200)

        # Run GC dry-run with default retention -> 0 eligible, history_only_blob_count >= 1
        _, gc_def = api_json(
            op, "POST", f"{base}/api/admin/gc",
            {"grace_secs": 3600, "dry_run": True, "history_keep_last": 20, "history_keep_days": 30},
            csrf=csrf, expected=200,
        )
        assert gc_def["deleted_blobs"] == []
        assert gc_def["history_only_blob_count"] >= 1

        # Backdate .gc-state.json for beta_file blob and run strict GC (keep_last=1, keep_days=0):
        # rev1 (tagged) survives; beta-only blob (unpinned/deleted branch) gets pruned; verify STILL passes!
        gc_state_path = data / ".gc-state.json"
        gc_state_path.write_text(json.dumps({
            "first_unreferenced_at": {beta_file["sha256"]: "2020-01-01T00:00:00Z"},
            "first_unreferenced_draft_blobs": {},
        }))
        _, gc_strict = api_json(
            op, "POST", f"{base}/api/admin/gc",
            {"grace_secs": 3600, "dry_run": False, "history_keep_last": 1, "history_keep_days": 0},
            csrf=csrf, expected=200,
        )
        assert beta_file["sha256"] in gc_strict["deleted_blobs"], gc_strict

        _, vrep = api_json(op, "POST", f"{base}/api/admin/verify", csrf=csrf, expected=200)
        assert vrep["ok"] is True, vrep

        # Confirm CLI `history log` works against the same data directory
        r_cli = base_tests.run([str(SRV), "history", "log", "foggia", "--data", str(data), "--json"])
        cli_log = json.loads(r_cli.stdout)
        assert cli_log["total"] >= 5

        print("\nALL VERSIONING, BRANCH-AS-VARIANT, RESTORE/UNDO, 3-WAY MERGE & GC RETENTION TESTS PASSED!")
    finally:
        if srv is not None:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except Exception:
                srv.kill()
        idp.close()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
