mod builder;
mod client_trust;
mod crypto;
mod external;
mod http;
mod mods;
mod oidc;
mod packages;
mod publish;
mod remote;
mod search;
mod storage;
mod validate;
mod versioning;

use builder::{
    SignProposalOptions, delete_draft, fetch_loader_versions, fetch_minecraft_versions, export_unsigned_from_draft, export_unsigned_unpublish,
    get_draft, import_live_pack_to_draft, ingest_custom_draft_file, init_drafts_table, list_drafts,
    modrinth_project, modrinth_required_deps, modrinth_resolve_version, modrinth_search, modrinth_versions, run_sign_proposal, save_draft,
};
use clap::{Parser, Subcommand};
use crypto::{HybridPublicKey, HybridKeyPair, KEYSET_FORMAT, PublicKeyBundle};
use http::{ServeConfig, run_serve};
use oidc::{AuthManager, OidcConfig};
use publish::{PublishOptions, run_example, run_publish, run_resign, run_unpublish};
use remote::{
    BundleOptions, PushOptions, run_bundle,
    run_bundle_unpublish, run_push, run_push_unpublish,
};
use rusqlite::{Connection, params};
use search::search_packs_fts;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use storage::{PublishLock, atomic_write_json, current_user, run_gc_with_retention, run_verify};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "packsync-srv",
    version,
    about = "Content-addressed, post-quantum signed (Ed25519 + ML-DSA-87) modpack publisher, OIDC admin UI & server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum ModrinthCmd {
    /// Search Modrinth for mods compatible with a Minecraft version and loader
    Search {
        query: String,
        #[arg(long)]
        mc: Option<String>,
        #[arg(long)]
        loader: Option<String>,
        #[arg(long, default_value_t = 15)]
        limit: usize,
    },
    /// Show full details for a Modrinth project ID or slug
    Info {
        project_id: String,
    },
    /// List compatible versions for a Modrinth project ID or slug
    Versions {
        project_id: String,
        #[arg(long)]
        mc: Option<String>,
        #[arg(long)]
        loader: Option<String>,
    },
    /// Resolve a Modrinth version (verifies SHA-512 & computes SHA-256) and add it to a draft or pack folder
    Add {
        version_id: String,
        /// Add to a saved SQLite draft in data/.packsync.db
        #[arg(long)]
        draft: Option<String>,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        title: Option<String>,
        /// Also resolve and add any missing required Modrinth dependencies to the draft
        #[arg(long)]
        with_deps: bool,
    },
}

#[derive(Subcommand)]
enum DraftCmd {
    /// List all saved pack drafts in data/.packsync.db
    List {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Show a saved draft as JSON
    Show {
        name: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Import a currently published live pack into a draft for editing
    Import {
        pack: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Upload/ingest a local file into data/blobs/ and attach it to a draft
    AddFile {
        draft: String,
        file: PathBuf,
        /// Relative path inside the game directory (e.g. mods/custom.jar or config/foo.json)
        #[arg(long)]
        path: String,
        /// Optional variant name to attach as an overlay instead of a base pack file
        #[arg(long)]
        variant: Option<String>,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Delete a saved draft (does not affect published packs)
    Delete {
        name: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Export an unsigned .psunsigned release proposal from a draft (for offline `sign`)
    ExportUnsigned {
        name: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Export an unsigned .psunsigned unpublish proposal for a live pack (for offline `sign`)
    UnpublishUnsigned {
        pack: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}


#[derive(Subcommand)]
enum HistoryCmd {
    /// Seed initial `main` commits for any currently live packs that have no version history yet
    Seed {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// List all packs tracked in version history
    Packs {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Show branches, tags, and live variants for a pack
    Refs {
        pack: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Show commit log for a pack (defaults to `main`, or pass `--ref <branch|tag|commit|--all>`)
    Log {
        pack: String,
        #[arg(long = "ref", default_value = "main")]
        rev_ref: String,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect a specific commit (branch, tag, `rev:N`, short/full commit hash, or `main~1`)
    Show {
        pack: String,
        rev: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Show a mod-aware diff between two refs or commits
    Diff {
        pack: String,
        from: String,
        to: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Create a new branch from a ref/commit (defaults to `main`)
    BranchCreate {
        pack: String,
        branch: String,
        #[arg(long, default_value = "main")]
        from: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Delete a non-main branch
    BranchDelete {
        pack: String,
        branch: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Tag a commit (tags protect blobs from GC indefinitely)
    TagCreate {
        pack: String,
        tag: String,
        target: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Delete a tag
    TagDelete {
        pack: String,
        tag: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Pin or unpin a commit to permanently protect its local blobs from GC
    Pin {
        pack: String,
        rev: String,
        #[arg(long)]
        unpin: bool,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
    /// Commit a saved Pack Builder draft snapshot onto a non-main branch
    CommitDraft {
        pack: String,
        #[arg(long)]
        branch: String,
        #[arg(short, long)]
        message: String,
        #[arg(long)]
        create_branch: bool,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Non-destructively restore a non-main branch to an earlier commit (creates a new restore commit)
    RestoreBranch {
        pack: String,
        #[arg(long)]
        branch: String,
        target: String,
        #[arg(short, long)]
        message: Option<String>,
        #[arg(long)]
        allow_partial: bool,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// 3-way merge a source branch/commit into a non-main target branch
    Merge {
        pack: String,
        source: String,
        #[arg(long)]
        into: String,
        #[arg(short, long)]
        message: Option<String>,
        /// Conflict resolution strategy: fail (default), ours, or theirs
        #[arg(long, default_value = "fail")]
        strategy: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Export an offline-signable .psunsigned proposal restoring any commit onto live `main`
    ExportRestore {
        pack: String,
        target: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(short, long)]
        message: Option<String>,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Export an offline-signable .psunsigned proposal publishing a branch as a live variant
    ExportVariant {
        pack: String,
        source: String,
        #[arg(long)]
        variant: String,
        #[arg(long)]
        source_variant: Option<String>,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(short, long)]
        message: Option<String>,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Export an offline-signable .psunsigned proposal promoting/merging a branch onto live `main`
    ExportMerge {
        pack: String,
        source: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(short, long)]
        message: Option<String>,
        /// Conflict strategy if main diverged: fail (default), ours, theirs
        #[arg(long, default_value = "fail")]
        strategy: String,
        #[arg(long)]
        no_three_way: bool,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Export an offline-signable .psunsigned proposal removing a single live variant from a pack
    ExportRemoveVariant {
        pack: String,
        #[arg(long)]
        variant: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
    },
}

#[derive(Subcommand)]
enum VersionsCmd {
    /// List official Minecraft versions from Mojang
    Minecraft {
        #[arg(long)]
        snapshots: bool,
    },
    /// List versions for a mod loader (fabric, neoforge, forge, quilt, vanilla)
    Loader {
        /// One of: fabric, neoforge, forge, quilt, vanilla
        loader: String,
        #[arg(long)]
        mc: Option<String>,
    },
}

#[derive(Subcommand)]
enum TokensCmd {
    /// List active persisted CLI push tokens in data/.packsync.db
    List {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        sub: Option<String>,
    },
    /// Revoke CLI push token(s) by token ID, --user, or --sub
    Revoke {
        /// Token ID to revoke (omit if using --user or --sub)
        id: Option<String>,
        /// Revoke all active CLI tokens for this username (case-insensitive)
        #[arg(long)]
        user: Option<String>,
        /// Revoke all active CLI tokens for this immutable OIDC subject (`sub`)
        #[arg(long)]
        sub: Option<String>,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
}

#[derive(Subcommand)]
enum SessionsCmd {
    /// List active web admin sessions in data/.packsync.db
    List {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        sub: Option<String>,
    },
    /// Revoke active web admin session(s) by session ID, --user, or --sub
    Revoke {
        /// Session ID to revoke (omit if using --user or --sub)
        sid: Option<String>,
        /// Revoke all active web sessions for this username (case-insensitive)
        #[arg(long)]
        user: Option<String>,
        /// Revoke all active web sessions for this immutable OIDC subject (`sub`)
        #[arg(long)]
        sub: Option<String>,
        /// Also revoke all active CLI push tokens for --user / --sub
        #[arg(long)]
        with_tokens: bool,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
    },
}

#[derive(Subcommand)]
enum RootCmd {
    /// Initialize Root v1 metadata and sign a .psproposal (optionally also writing raw envelope)
    Init {
        #[arg(long)]
        origin: String,
        #[arg(long, default_value_t = 2)]
        threshold: usize,
        /// Maintainer public key JSON file(s) (repeatable)
        #[arg(long = "pub-key", alias = "pub")]
        pub_keys: Vec<PathBuf>,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(short, long, default_value = "root-v1.psproposal")]
        out: PathBuf,
        /// Optional path to also write raw packsync-signed-v1 root envelope (for baking into packsync.jar)
        #[arg(long)]
        raw_out: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
    /// Propose a sequential Root v(N+1) key rotation (requires old AND new thresholds)
    Propose {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        current_root: Option<PathBuf>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long, env = "PACKSYNC_TRUST_CACHE")]
        trust_cache: Option<PathBuf>,
        #[arg(long)]
        trust_on_first_use: bool,
        #[arg(long)]
        replace_key: Option<String>,
        #[arg(long)]
        with: Option<PathBuf>,
        #[arg(long = "add")]
        add_pubs: Vec<PathBuf>,
        #[arg(long = "remove", alias = "remove-key")]
        remove_keys: Vec<String>,
        #[arg(long)]
        threshold: Option<usize>,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(short, long, default_value = "root-next.psproposal")]
        out: PathBuf,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum KeysetCmd {
    /// Propose an updated operational /client/keys.json (signed by cold Root keys)
    Propose {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long)]
        current_keys: Option<PathBuf>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long, env = "PACKSYNC_TRUST_CACHE")]
        trust_cache: Option<PathBuf>,
        #[arg(long)]
        trust_on_first_use: bool,
        /// Add or update operational public key JSON file(s) (repeatable)
        #[arg(long = "add")]
        add_pubs: Vec<PathBuf>,
        /// Optional comma-separated roles for added/updated key(s): client,pack,index (defaults to all roles for new keys, or preserves existing roles when updating)
        #[arg(long, value_delimiter = ',')]
        roles: Option<Vec<String>>,
        /// Optional comma-separated pack scope for added key(s) (e.g. "*" or "val-di-foggia")
        #[arg(long, value_delimiter = ',')]
        packs: Option<Vec<String>>,
        /// Optional OIDC principal binding(s) for added key (e.g. "sub:<authentik_sub>")
        #[arg(long = "principal", value_delimiter = ',')]
        principals: Option<Vec<String>>,
        /// Explicitly allow non-'sub:' principals (e.g. 'user:<name>') to be published in public /client/keys.json
        #[arg(long = "allow-non-sub-principal")]
        allow_non_sub_principal: bool,
        /// Revoke operational key_id(s) (repeatable)
        #[arg(long = "revoke")]
        revoke: Vec<String>,
        /// Explicit keyset revision number (useful for offline recovery after emergency Root rotation)
        #[arg(long)]
        revision: Option<u64>,
        #[arg(long)]
        client_threshold: Option<usize>,
        #[arg(long)]
        pack_threshold: Option<usize>,
        #[arg(long)]
        index_threshold: Option<usize>,
        #[arg(long, default_value_t = 180)]
        expires_days: u64,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(short, long, default_value = "keys.psproposal")]
        out: PathBuf,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ClientCmd {
    /// Propose a signed packsync-core.jar release (/client/release.json)
    Propose {
        core_jar: PathBuf,
        #[arg(long)]
        version: String,
        #[arg(long, default_value_t = 17)]
        min_java: u32,
        #[arg(long, default_value_t = 180)]
        expires_days: u64,
        #[arg(long)]
        notes: Option<String>,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        origin: Option<String>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long, env = "PACKSYNC_TRUST_CACHE")]
        trust_cache: Option<PathBuf>,
        #[arg(long)]
        trust_on_first_use: bool,
        #[arg(long)]
        revision: Option<u64>,
        /// Do not embed packsync-core.jar inside the .psproposal (blob must already exist on server)
        #[arg(long)]
        no_embed_jar: bool,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(short, long, default_value = "client-release.psproposal")]
        out: PathBuf,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum TrustCmd {
    /// Seed & verify the local maintainer trust cache for a server origin (eliminates --root-keys on future commands)
    Init {
        #[arg(long)]
        server: String,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long, env = "PACKSYNC_TRUST_CACHE")]
        trust_cache: Option<PathBuf>,
        /// Accept initial Root v1 non-interactively after printing fingerprints (for automation)
        #[arg(long)]
        trust_on_first_use: bool,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Refresh & verify Root chain, operational keys.json, and release.json into the local trust cache
    Sync {
        #[arg(long)]
        server: String,
        #[arg(long, env = "PACKSYNC_TRUST_CACHE")]
        trust_cache: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
    },
    /// Display cached verified trust anchors and operational keys
    Status {
        #[arg(long)]
        server: Option<String>,
        #[arg(long, env = "PACKSYNC_TRUST_CACHE")]
        trust_cache: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
    },
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a new hybrid Ed25519 + ML-DSA-87 signing keypair
    Keygen {
        #[arg(long, default_value = "packsync-signing.key")]
        out: PathBuf,
        #[arg(long, default_value = "packsync-key.pub.json")]
        pub_out: PathBuf,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Publish pack source folders directly into a local data/ directory (offline-signed)
    Publish {
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        client_jar: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        index_expires_days: Option<u64>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Build an offline-signed .psbundle release archive for upload in the /admin Web UI
    Bundle {
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        #[arg(short, long, default_value = "release.psbundle")]
        out: PathBuf,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: String,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        client_jar: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        index_expires_days: Option<u64>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Build an offline-signed .psbundle that removes a pack from a remote server
    BundleUnpublish {
        pack: String,
        #[arg(long)]
        server: String,
        #[arg(short, long, default_value = "unpublish.psbundle")]
        out: PathBuf,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Verify and apply (or --dry-run preview) a signed .psbundle locally without private keys
    Apply {
        bundle: PathBuf,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        insecure_dev: bool,
    },

    /// Sign offline and push missing blobs + signed manifests directly to a remote packsync server
    Push {
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        #[arg(long)]
        server: String,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        base_url: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        index_expires_days: Option<u64>,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Sign an unpublish index update offline and push it directly to a remote server
    PushUnpublish {
        pack: String,
        #[arg(long)]
        server: String,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Review and offline-sign an unsigned .psunsigned proposal exported from Pack Builder or `draft`
    Sign {
        input: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
        #[arg(long)]
        push: bool,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        /// Optional packsync.jar to package & sign packsync-installer.jar + .mrpack / prism.zip into the .psbundle
        #[arg(long)]
        client_jar: Option<PathBuf>,
        #[arg(short = 'y', long)]
        yes: bool,
        /// Permit --yes auto-signing when sensitive/unlisted packs/index.json changes are detected
        #[arg(long)]
        allow_index_changes: bool,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// FTS5 search over published packs (by name, MC version, loader, variant, signer, or mod filename)
    Search {
        query: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        /// Query a remote server's /api/admin/packs/search endpoint instead of local data/
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(long)]
        insecure_dev: bool,
    },

    /// Search Modrinth, list mod versions, and add mods to drafts from the CLI
    Modrinth {
        #[command(subcommand)]
        sub: ModrinthCmd,
    },

    /// List official Minecraft and mod loader versions (fabric, neoforge, forge, quilt)
    Versions {
        #[command(subcommand)]
        sub: VersionsCmd,
    },

    /// Manage Pack Builder drafts & export .psunsigned proposals from the CLI
    Draft {
        #[command(subcommand)]
        sub: DraftCmd,
    },

    /// Inspect or revoke persisted CLI push tokens in data/.packsync.db
    Tokens {
        #[command(subcommand)]
        sub: TokensCmd,
    },

    /// Inspect or revoke active Admin Web UI sessions in data/.packsync.db
    Sessions {
        #[command(subcommand)]
        sub: SessionsCmd,
    },

    /// Inspect the audit log (data/publish.log)
    Audit {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },

    /// Re-sign all locally published manifests and packs/index.json (for key rotation or expiry refresh)
    Resign {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "extra-key")]
        extra_keys: Vec<PathBuf>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        expires_days: Option<u64>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Remove a pack locally and re-sign packs/index.json
    Unpublish {
        pack: String,
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Manage offline TUF-lite Root metadata (2-of-3 cold Root keys)
    Root {
        #[command(subcommand)]
        sub: RootCmd,
    },

    /// Manage operational keyset (/client/keys.json) proposals
    Keyset {
        #[command(subcommand)]
        sub: KeysetCmd,
    },

    /// Propose signed packsync-core.jar client releases (/client/release.json)
    Client {
        #[command(subcommand)]
        sub: ClientCmd,
    },

    /// Manage the local verified maintainer trust cache (Root + dynamic operational keys)
    Trust {
        #[command(subcommand)]
        sub: TrustCmd,
    },

    /// Review a sanitized diff of a .psproposal, append your co-signature, and optionally --push it
    Cosign {
        input: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Also export the updated raw signed envelope JSON (e.g., packsync-root.json after 2-of-3 Root v1 co-signing)
        #[arg(long = "raw-out")]
        raw_out: Option<PathBuf>,
        #[arg(long, env = "PACKSYNC_SIGNING_KEY")]
        key: PathBuf,
        #[arg(long)]
        push: bool,
        #[arg(long)]
        server: Option<String>,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long, env = "PACKSYNC_TRUST_CACHE")]
        trust_cache: Option<PathBuf>,
        #[arg(long)]
        trust_on_first_use: bool,
        #[arg(long)]
        token: Option<String>,
        #[arg(long)]
        token_env: Option<String>,
        #[arg(short = 'y', long)]
        yes: bool,
        #[arg(long)]
        insecure_dev: bool,
        #[arg(long)]
        passphrase_env: Option<String>,
        #[arg(long)]
        passphrase_file: Option<PathBuf>,
    },

    /// Verify all blobs on disk, manifest references, client trust chain, and Ed25519 + ML-DSA-87 signatures
    Verify {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long)]
        insecure_dev: bool,
    },

    /// Git-like pack versioning: commits, branches, tags, diffs, 3-way merges, restore & variant publishing
    History {
        #[command(subcommand)]
        cmd: HistoryCmd,
    },

    /// Garbage-collect blobs unreferenced for at least --grace-secs (minimum 3600s)
    Gc {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, default_value_t = 86400)]
        grace_secs: u64,
        #[arg(long)]
        dry_run: bool,
        /// Retain local blobs for at least the last N commits per pack (0 = only branch HEADs, tags, pins & keep-days)
        #[arg(long, env = "PACKSYNC_HISTORY_KEEP_LAST", default_value_t = versioning::DEFAULT_HISTORY_KEEP_LAST)]
        history_keep_last: usize,
        /// Retain local blobs for commits newer than D days (0 = disabled)
        #[arg(long, env = "PACKSYNC_HISTORY_KEEP_DAYS", default_value_t = versioning::DEFAULT_HISTORY_KEEP_DAYS)]
        history_keep_days: u64,
    },

    /// Serve public endpoints + optional Authentik OIDC Admin UI & zero-key upload API
    Serve {
        #[arg(long, env = "PACKSYNC_DATA_DIR", default_value = "data")]
        data: PathBuf,
        #[arg(long, env = "PACKSYNC_LISTEN", default_value = "127.0.0.1:8080")]
        listen: String,
        #[arg(long, env = "PUBLIC_BASE_URL")]
        public_url: Option<String>,
        /// Pinned initial packsync-root.json for verifying dynamic /client/root/* & /client/keys.json (required in production)
        #[arg(long = "root-keys", env = "PACKSYNC_ROOT_KEYS")]
        root_keys: Option<PathBuf>,
        #[arg(long, env = "OIDC_ISSUER_URL")]
        oidc_issuer: Option<String>,
        #[arg(long, env = "OIDC_CLIENT_ID")]
        oidc_client_id: Option<String>,
        #[arg(long, env = "OIDC_CLIENT_SECRET")]
        oidc_client_secret: Option<String>,
        /// Path to file containing OIDC_CLIENT_SECRET (preferred over raw env var)
        #[arg(long, env = "OIDC_CLIENT_SECRET_FILE")]
        oidc_client_secret_file: Option<PathBuf>,
        #[arg(long, env = "OIDC_REQUIRED_GROUP", default_value = "packsync-maintainers")]
        oidc_required_group: String,
        #[arg(long, env = "OIDC_GROUPS_CLAIM", default_value = "groups")]
        oidc_groups_claim: String,
        #[arg(long, env = "SESSION_SECRET")]
        session_secret: Option<String>,
        /// Path to file containing SESSION_SECRET (preferred over raw env var)
        #[arg(long, env = "SESSION_SECRET_FILE")]
        session_secret_file: Option<PathBuf>,
        #[arg(long, env = "PACKSYNC_KEY_BINDINGS")]
        key_bindings: Option<String>,
        /// Maximum total bytes allowed in private staging directory data/draft-blobs/ (default 2 GiB)
        #[arg(long, env = "PACKSYNC_MAX_DRAFT_BLOB_BYTES", default_value_t = http::DEFAULT_MAX_DRAFT_BLOB_BYTES)]
        max_draft_blob_bytes: u64,
        /// Maximum total bytes allowed in temporary upload directory data/tmp/ (default 2 GiB)
        #[arg(long, env = "PACKSYNC_MAX_TMP_BYTES", default_value_t = http::DEFAULT_MAX_TMP_BYTES)]
        max_tmp_bytes: u64,
        /// Trust X-Real-IP / rightmost X-Forwarded-For from trusted reverse-proxy peers for rate limiting
        #[arg(long, env = "PACKSYNC_TRUST_PROXY")]
        trust_proxy: bool,
        /// Optional comma-separated IP/CIDR allowlist of trusted reverse proxies (e.g. "10.0.0.4/32,10.0.0.5/32,172.16.0.0/12")
        #[arg(long, env = "PACKSYNC_TRUSTED_PROXIES")]
        trusted_proxies: Option<String>,
        /// Per-IP requests/min limit for /auth/* and /admin (0 disables in-app limiting)
        #[arg(long, env = "PACKSYNC_AUTH_RATE_LIMIT", default_value_t = http::DEFAULT_AUTH_RATE_LIMIT_PER_MIN)]
        auth_rate_limit: u32,
        /// Per-IP requests/min limit for /api/admin/* and /auth/logout (0 disables in-app limiting)
        #[arg(long, env = "PACKSYNC_ADMIN_RATE_LIMIT", default_value_t = http::DEFAULT_ADMIN_RATE_LIMIT_PER_MIN)]
        admin_rate_limit: u32,
        /// Retention period in days for expired/revoked CLI push tokens (0 = keep indefinitely)
        #[arg(long, env = "PACKSYNC_CLI_TOKEN_RETENTION_DAYS", default_value_t = 0)]
        cli_token_retention_days: u64,
        #[arg(long, env = "PACKSYNC_INSECURE_DEV")]
        insecure_dev: bool,
    },

    /// Probe local /healthz endpoint (for shell-less distroless container HEALTHCHECK)
    Healthcheck {
        #[arg(long, default_value = "http://127.0.0.1:8080/healthz")]
        url: String,
    },

    /// Create an example pack source directory with fake Fabric mods
    Example {
        #[arg(default_value = "packs-src")]
        dest: PathBuf,
    },
}

fn open_local_db(data_dir: &Path) -> Result<Connection, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    fs::create_dir_all(data_dir).map_err(|e| format!("create {}: {e}", data_dir.display()))?;
    let db_path = data_dir.join(".packsync.db");
    if !db_path.exists() {
        let _ = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .mode(0o600)
            .open(&db_path);
    }
    let _ = fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600));
    let conn = Connection::open(&db_path)
        .map_err(|e| format!("open {}: {e}", db_path.display()))?;
    conn.execute_batch("PRAGMA busy_timeout = 5000;")
        .map_err(|e| format!("sqlite pragma: {e}"))?;
    for suffix in ["-wal", "-shm"] {
        let mut side = db_path.as_os_str().to_os_string();
        side.push(suffix);
        let sp = Path::new(&side);
        if sp.exists() {
            let _ = fs::set_permissions(sp, fs::Permissions::from_mode(0o600));
        }
    }
    oidc::ensure_cli_tokens_migrations(&conn)?;
    init_drafts_table(&conn)?;
    search::init_fts_tables(&conn)?;
    Ok(conn)
}

fn read_passphrase(
    prompt: &str,
    confirm: bool,
    env_var: Option<&str>,
    file: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if let Some(var) = env_var {
        let v = std::env::var(var)
            .map_err(|_| format!("passphrase environment variable '{var}' is not set"))?;
        return Ok(Zeroizing::new(v.into_bytes()));
    }
    if let Some(p) = file {
        let s = fs::read_to_string(p)
            .map_err(|e| format!("read passphrase file {}: {e}", p.display()))?;
        let line = s.lines().next().unwrap_or("").to_string();
        return Ok(Zeroizing::new(line.into_bytes()));
    }
    let p1 = Zeroizing::new(
        rpassword::prompt_password(prompt)
            .map_err(|e| format!("read passphrase: {e}"))?
            .into_bytes(),
    );
    if p1.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    if confirm {
        let p2 = Zeroizing::new(
            rpassword::prompt_password("Confirm passphrase: ")
                .map_err(|e| format!("read passphrase confirmation: {e}"))?
                .into_bytes(),
        );
        if *p1 != *p2 {
            return Err("passphrases do not match".into());
        }
    }
    Ok(p1)
}

fn resolve_secret_opt(
    val: Option<String>,
    file: Option<PathBuf>,
    name: &str,
) -> Result<Option<String>, String> {
    if let Some(p) = file {
        let raw = fs::read_to_string(&p)
            .map_err(|e| format!("read {name}_FILE {}: {e}", p.display()))?;
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err(format!("{name}_FILE {} is empty", p.display()));
        }
        return Ok(Some(trimmed));
    }
    Ok(val.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

fn resolve_token(token: Option<String>, token_env: Option<String>) -> Result<Option<String>, String> {
    if let Some(t) = token {
        eprintln!("WARNING: passing --token on the command line may expose it in process listings and shell history; prefer --token-env");
        return Ok(Some(t));
    }
    if let Some(var) = token_env {
        let v = std::env::var(&var)
            .map_err(|_| format!("token environment variable '{var}' is not set"))?;
        return Ok(Some(v));
    }
    Ok(None)
}

fn load_keys(
    primary: &Path,
    extras: &[PathBuf],
    env_var: Option<&str>,
    file: Option<&Path>,
) -> Result<Vec<HybridKeyPair>, String> {
    let mut keys = Vec::with_capacity(1 + extras.len());
    let prompt = format!("Passphrase for {}: ", primary.display());
    let pass = read_passphrase(&prompt, false, env_var, file)?;
    keys.push(HybridKeyPair::load_encrypted(primary, &pass)?);
    for ex in extras {
        let ex_prompt = format!("Passphrase for extra key {}: ", ex.display());
        let kp = if env_var.is_some() || file.is_some() {
            HybridKeyPair::load_encrypted(ex, &pass)?
        } else {
            let ep = read_passphrase(&ex_prompt, false, None, None)?;
            HybridKeyPair::load_encrypted(ex, &ep)?
        };
        keys.push(kp);
    }
    Ok(keys)
}

fn resolve_cli_trusted_policy(
    root_keys: Option<&PathBuf>,
    server: Option<&str>,
    insecure_dev: bool,
) -> Result<Option<remote::OwnedTrustPolicy>, String> {
    if let Some(srv) = server {
        let interactive = std::io::IsTerminal::is_terminal(&std::io::stdin());
        if let Some(ks) = client_trust::resolve_trusted_keys_for_server(
            srv,
            root_keys.map(PathBuf::as_path),
            None,
            false,
            interactive,
            insecure_dev,
        )? {
            return Ok(Some(remote::OwnedTrustPolicy::Dynamic(ks)));
        }
    }
    Ok(None)
}

fn load_local_dynamic_keys(
    data: &Path,
    root_keys: Option<&Path>,
    insecure_dev: bool,
) -> Result<Option<Vec<HybridPublicKey>>, String> {
    let ks = client_trust::load_verified_keyset_only(data, root_keys, None, true, insecure_dev)?;
    Ok(ks.map(|k| k.keys.into_iter().map(|(_, pk)| pk).collect()))
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen {
            out,
            pub_out,
            label,
            passphrase_env,
            passphrase_file,
        } => {
            let pass = read_passphrase(
                "Enter passphrase for new signing key: ",
                true,
                passphrase_env.as_deref(),
                passphrase_file.as_deref(),
            )?;
            let kp = HybridKeyPair::generate(label)?;
            kp.save_encrypted(&out, &pass)?;

            let bundle = PublicKeyBundle {
                format: KEYSET_FORMAT.to_string(),
                keys: vec![kp.public_entry()],
            };
            atomic_write_json(&pub_out, &bundle)?;

            println!("Generated hybrid Ed25519 + ML-DSA-87 keypair");
            println!("  Key ID:      {}", kp.key_id);
            println!("  Private key: {} (mode 0600 — keep OFFLINE, never upload to web server)", out.display());
            println!("  Public key:  {} (pass to `root init --pub-key` or `keyset propose --add`)", pub_out.display());
            Ok(())
        }
        Commands::Publish {
            sources,
            data,
            base_url,
            key,
            extra_keys,
            root_keys,
            client_jar,
            insecure_dev,
            dry_run,
            index_expires_days,
            passphrase_env,
            passphrase_file,
        } => {
            let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = load_local_dynamic_keys(&data, root_keys.as_deref(), insecure_dev)?;
            run_publish(PublishOptions {
                sources,
                data_dir: data,
                public_base_url: base_url,
                signers: refs,
                trusted_keys: trusted.as_deref(),
                client_jar,
                insecure_dev,
                dry_run,
                index_expires_days,
            })
        }
        Commands::Bundle {
            sources,
            out,
            base_url,
            server,
            token,
            token_env,
            key,
            extra_keys,
            root_keys,
            client_jar,
            insecure_dev,
            index_expires_days,
            passphrase_env,
            passphrase_file,
        } => {
            let tok = resolve_token(token, token_env)?;
            let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = resolve_cli_trusted_policy(root_keys.as_ref(), server.as_deref(), insecure_dev)?;
            run_bundle(BundleOptions {
                sources,
                out,
                public_base_url: base_url,
                server_url: server,
                token: tok,
                signers: refs,
                trusted_policy: trusted,
                client_jar,
                insecure_dev,
                index_expires_days,
            })
        }
        Commands::BundleUnpublish {
            pack,
            server,
            out,
            key,
            root_keys,
            insecure_dev,
            passphrase_env,
            passphrase_file,
        } => {
            let loaded = load_keys(&key, &[], passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = resolve_cli_trusted_policy(root_keys.as_ref(), Some(&server), insecure_dev)?;
            run_bundle_unpublish(&pack, &server, &out, &refs, trusted.as_ref().map(remote::OwnedTrustPolicy::as_policy).as_ref(), insecure_dev)
        }
        Commands::Apply {
            bundle,
            data,
            root_keys,
            dry_run,
            insecure_dev,
        } => {
            let ks = client_trust::load_verified_keyset_only(
                &data,
                root_keys.as_deref(),
                None,
                true,
                insecure_dev,
            )?
            .ok_or_else(|| {
                "apply requires verified data/client/keys.json (pass --root-keys <packsync-root.json>)"
                    .to_string()
            })?;
            let owned_policy = remote::OwnedTrustPolicy::Dynamic(ks);
            let policy = owned_policy.as_policy();
            let prev = if dry_run {
                remote::preview_psbundle_file_with_policy(&bundle, &data, &policy, None, insecure_dev)?
            } else {
                let p = remote::apply_psbundle_file_with_policy(
                    &bundle,
                    &data,
                    &policy,
                    None,
                    &current_user(),
                    "cli-apply",
                    insecure_dev,
                )?;
                if let Ok(conn) = open_local_db(&data) {
                    let flat = owned_policy.flat_keys();
                    let _ = search::rebuild_packs_fts(&conn, &data, &flat);
                }
                p
            };
            println!(
                "{}: index rev {} -> {}, {} variant(s), {} new blob(s)",
                if dry_run { "PREVIEW OK" } else { "APPLIED OK" },
                prev.index_old_revision,
                prev.index_new_revision,
                prev.variants.len(),
                prev.new_blobs
            );
            Ok(())
        }
        Commands::Push {
            sources,
            server,
            base_url,
            token,
            token_env,
            key,
            extra_keys,
            root_keys,
            insecure_dev,
            index_expires_days,
            passphrase_env,
            passphrase_file,
        } => {
            let tok = resolve_token(token, token_env)?
                .ok_or_else(|| "push requires --token or --token-env (mint one in /admin)".to_string())?;
            let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = resolve_cli_trusted_policy(root_keys.as_ref(), Some(&server), insecure_dev)?;
            run_push(PushOptions {
                sources,
                server_url: server,
                public_base_url: base_url,
                token: tok,
                signers: refs,
                trusted_policy: trusted,
                insecure_dev,
                index_expires_days,
            })
        }
        Commands::PushUnpublish {
            pack,
            server,
            token,
            token_env,
            key,
            root_keys,
            insecure_dev,
            passphrase_env,
            passphrase_file,
        } => {
            let tok = resolve_token(token, token_env)?
                .ok_or_else(|| "push-unpublish requires --token or --token-env".to_string())?;
            let loaded = load_keys(&key, &[], passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = resolve_cli_trusted_policy(root_keys.as_ref(), Some(&server), insecure_dev)?;
            run_push_unpublish(&pack, &server, &tok, &refs, trusted.as_ref().map(remote::OwnedTrustPolicy::as_policy).as_ref(), insecure_dev)
        }
        Commands::Sign {
            input,
            out,
            push,
            server,
            token,
            token_env,
            key,
            extra_keys,
            root_keys,
            client_jar,
            yes,
            allow_index_changes,
            insecure_dev,
            passphrase_env,
            passphrase_file,
        } => {
            let tok = resolve_token(token, token_env)?;
            let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = resolve_cli_trusted_policy(root_keys.as_ref(), server.as_deref(), insecure_dev)?;
            run_sign_proposal(SignProposalOptions {
                input,
                out_bundle: out,
                push,
                server_override: server,
                token: tok,
                signers: refs,
                trusted_policy: trusted,
                client_jar,
                yes,
                allow_index_changes,
                insecure_dev,
            })
        }
        Commands::Search {
            query,
            data,
            root_keys,
            server,
            token,
            token_env,
            insecure_dev,
        } => {
            if let Some(srv) = server {
                let srv = validate::validate_public_base_url(&srv, insecure_dev)?;
                let tok = resolve_token(token, token_env)?
                    .ok_or_else(|| "remote search requires --token or --token-env".to_string())?;
                let mut u = url::Url::parse(&format!("{srv}/api/admin/packs/search"))
                    .map_err(|e| format!("bad server URL: {e}"))?;
                u.query_pairs_mut().append_pair("q", &query);
                let agent = ureq::Agent::new_with_config(
                    ureq::Agent::config_builder()
                        .timeout_global(Some(std::time::Duration::from_secs(30)))
                        .max_redirects(0)
                        .build(),
                );
                let mut resp = agent
                    .get(u.as_str())
                    .header("Authorization", &format!("Bearer {tok}"))
                    .call()
                    .map_err(|e| format!("search request failed: {e}"))?;
                let v: Value = resp.body_mut().read_json().map_err(|e| format!("parse search: {e}"))?;
                let hits = v.get("hits").and_then(Value::as_array).cloned().unwrap_or_default();
                if hits.is_empty() {
                    println!("No packs matched '{query}'.");
                } else {
                    for h in hits {
                        let name = h.get("name").and_then(Value::as_str).unwrap_or("?");
                        let files: Vec<&str> = h
                            .get("matched_files")
                            .and_then(Value::as_array)
                            .map(|a| a.iter().filter_map(Value::as_str).collect())
                            .unwrap_or_default();
                        let safe_name = builder::sanitize_terminal_str(name);
                        if files.is_empty() {
                            println!("  {safe_name}");
                        } else {
                            let safe_files: Vec<String> = files
                                .iter()
                                .map(|f| builder::sanitize_terminal_str(f))
                                .collect();
                            println!("  {safe_name}  [files: {}]", safe_files.join(", "));
                        }
                    }
                }
                return Ok(());
            }
            let keys = load_local_dynamic_keys(&data, root_keys.as_deref(), insecure_dev)?.unwrap_or_default();
            let conn = open_local_db(&data)?;
            let hits = search_packs_fts(&conn, &data, &keys, &query)?;
            if hits.is_empty() {
                println!("No packs matched '{query}'.");
            } else {
                for h in hits {
                    if h.matched_files.is_empty() {
                        println!("  {}", h.name);
                    } else {
                        println!("  {}  [files: {}]", h.name, h.matched_files.join(", "));
                    }
                }
            }
            Ok(())
        }
        Commands::Modrinth { sub } => match sub {
            ModrinthCmd::Search { query, mc, loader, limit } => {
                let res = modrinth_search(&query, mc.as_deref(), loader.as_deref(), limit)?;
                let hits = res.get("hits").and_then(Value::as_array).cloned().unwrap_or_default();
                for h in hits {
                    println!(
                        "{:<10}  {:<28}  client:{:<8} server:{:<8}  {}",
                        builder::sanitize_terminal_str(h.get("project_id").and_then(Value::as_str).unwrap_or("")),
                        builder::sanitize_terminal_str(h.get("slug").and_then(Value::as_str).unwrap_or("")),
                        builder::sanitize_terminal_str(h.get("client_side").and_then(Value::as_str).unwrap_or("?")),
                        builder::sanitize_terminal_str(h.get("server_side").and_then(Value::as_str).unwrap_or("?")),
                        builder::sanitize_terminal_str(h.get("title").and_then(Value::as_str).unwrap_or("")),
                    );
                }
                Ok(())
            }
            ModrinthCmd::Info { project_id } => {
                let p = modrinth_project(&project_id)?;
                println!(
                    "{} ({})",
                    builder::sanitize_terminal_str(p.get("title").and_then(Value::as_str).unwrap_or("")),
                    builder::sanitize_terminal_str(p.get("slug").and_then(Value::as_str).unwrap_or("")),
                );
                println!("  ID:        {}", builder::sanitize_terminal_str(p.get("id").and_then(Value::as_str).unwrap_or("")));
                println!(
                    "  Client:    {} | Server: {}",
                    builder::sanitize_terminal_str(p.get("client_side").and_then(Value::as_str).unwrap_or("?")),
                    builder::sanitize_terminal_str(p.get("server_side").and_then(Value::as_str).unwrap_or("?")),
                );
                println!("  Downloads: {}", p.get("downloads").and_then(Value::as_u64).unwrap_or(0));
                println!("  Summary:   {}", builder::sanitize_terminal_str(p.get("description").and_then(Value::as_str).unwrap_or("")));
                Ok(())
            }
            ModrinthCmd::Versions { project_id, mc, loader } => {
                let res = modrinth_versions(&project_id, mc.as_deref(), loader.as_deref())?;
                let arr = res.as_array().cloned().unwrap_or_default();
                for v in arr.iter().take(20) {
                    println!(
                        "{:<10}  {:<22}  ({:<7})  {}",
                        builder::sanitize_terminal_str(v.get("id").and_then(Value::as_str).unwrap_or("")),
                        builder::sanitize_terminal_str(v.get("version_number").and_then(Value::as_str).unwrap_or("")),
                        builder::sanitize_terminal_str(v.get("version_type").and_then(Value::as_str).unwrap_or("")),
                        builder::sanitize_terminal_str(v.get("name").and_then(Value::as_str).unwrap_or("")),
                    );
                }
                Ok(())
            }
            ModrinthCmd::Add { version_id, draft, data, title, with_deps } => {
                let df = modrinth_resolve_version(&version_id, title, None, None)?;
                if let Some(dname) = draft {
                    let conn = open_local_db(&data)?;
                    let mut d = get_draft(&conn, &dname)?
                        .ok_or_else(|| format!("draft '{dname}' not found (use `draft import` first)"))?;
                    if let Some(pos) = d.files.iter().position(|f| f.path.eq_ignore_ascii_case(&df.path)) {
                        d.files[pos] = df.clone();
                    } else {
                        d.files.push(df.clone());
                    }
                    println!("Added {} (sha256:{}) to draft '{dname}'", df.path, &df.sha256[..12]);
                    if with_deps {
                        let existing_pids: Vec<String> = d.files.iter().filter_map(|f| f.modrinth_project_id.clone()).collect();
                        let existing_paths: Vec<String> = d.files.iter().map(|f| f.path.clone()).collect();
                        let deps = modrinth_required_deps(
                            &version_id,
                            d.minecraft.as_deref(),
                            d.loader.as_deref(),
                            &existing_pids,
                            &existing_paths,
                        )?;
                        for dep in deps {
                            if dep.already_present { continue; }
                            if let Some(ref dvid) = dep.version_id {
                                let ddf = modrinth_resolve_version(
                                    dvid,
                                    Some(dep.title.clone()),
                                    dep.client_side.clone(),
                                    dep.server_side.clone(),
                                )?;
                                if let Some(pos) = d.files.iter().position(|f| f.path.eq_ignore_ascii_case(&ddf.path)) {
                                    d.files[pos] = ddf.clone();
                                } else {
                                    d.files.push(ddf.clone());
                                }
                                println!("  + added required dependency {} ({})", dep.title, ddf.path);
                            }
                        }
                    }
                    save_draft(&conn, &d, &current_user())?;
                } else {
                    println!("{}", serde_json::to_string_pretty(&df).unwrap());
                }
                Ok(())
            }
        },
        Commands::Versions { sub } => match sub {
            VersionsCmd::Minecraft { snapshots } => {
                for v in fetch_minecraft_versions(snapshots) {
                    println!("{v}");
                }
                Ok(())
            }
            VersionsCmd::Loader { loader, mc } => {
                for v in fetch_loader_versions(&loader, mc.as_deref())? {
                    println!("{v}");
                }
                Ok(())
            }
        },
        Commands::Draft { sub } => match sub {
            DraftCmd::List { data } => {
                let conn = open_local_db(&data)?;
                let drafts = list_drafts(&conn)?;
                if drafts.is_empty() {
                    println!("No saved drafts.");
                } else {
                    for d in drafts {
                        println!(
                            "{:<24}  mc:{:<8}  loader:{:<16}  {} files, {} variant(s)  (by {})",
                            d.name,
                            d.minecraft.as_deref().unwrap_or("-"),
                            d.loader.as_deref().unwrap_or("-"),
                            d.files,
                            d.variants,
                            d.updated_by
                        );
                    }
                }
                Ok(())
            }
            DraftCmd::Show { name, data } => {
                let conn = open_local_db(&data)?;
                let d = get_draft(&conn, &name)?.ok_or_else(|| format!("draft '{name}' not found"))?;
                println!("{}", serde_json::to_string_pretty(&d).unwrap());
                Ok(())
            }
            DraftCmd::Import { pack, data } => {
                let conn = open_local_db(&data)?;
                let d = import_live_pack_to_draft(&data, &pack)?;
                save_draft(&conn, &d, &current_user())?;
                println!("Imported live pack '{pack}' into draft ({} base files, {} variant(s))", d.files.len(), d.variants.len());
                Ok(())
            }
            DraftCmd::AddFile { draft, file, path, variant, data } => {
                let bytes = fs::read(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
                let df = ingest_custom_draft_file(&data, &path, &bytes)?;
                let conn = open_local_db(&data)?;
                let mut d = get_draft(&conn, &draft)?.ok_or_else(|| format!("draft '{draft}' not found"))?;
                if let Some(vn) = variant {
                    let v = d.variants.entry(vn.clone()).or_default();
                    if let Some(pos) = v.overlays.iter().position(|f| f.path.eq_ignore_ascii_case(&df.path)) {
                        v.overlays[pos] = df.clone();
                    } else {
                        v.overlays.push(df.clone());
                    }
                    println!("Attached overlay {} to draft '{draft}/{vn}' (sha256:{})", df.path, &df.sha256[..12]);
                } else {
                    if let Some(pos) = d.files.iter().position(|f| f.path.eq_ignore_ascii_case(&df.path)) {
                        d.files[pos] = df.clone();
                    } else {
                        d.files.push(df.clone());
                    }
                    println!("Attached {} to draft '{draft}' (sha256:{})", df.path, &df.sha256[..12]);
                }
                save_draft(&conn, &d, &current_user())?;
                Ok(())
            }
            DraftCmd::Delete { name, data } => {
                let conn = open_local_db(&data)?;
                if delete_draft(&conn, &name)? {
                    println!("Deleted draft '{name}'");
                    Ok(())
                } else {
                    Err(format!("draft '{name}' not found"))
                }
            }
            DraftCmd::ExportUnsigned { name, data, base_url, out } => {
                let conn = open_local_db(&data)?;
                let d = get_draft(&conn, &name)?.ok_or_else(|| format!("draft '{name}' not found"))?;
                let exp = export_unsigned_from_draft(&d, &data, &base_url, &current_user())?;
                for w in &exp.warnings {
                    eprintln!("  WARNING: {w}");
                }
                let dest = out.unwrap_or_else(|| PathBuf::from(&exp.filename));
                atomic_write_json(&dest, &exp.proposal)?;
                println!("Wrote unsigned release proposal {} — sign with `packsync-srv sign {}`", dest.display(), dest.display());
                Ok(())
            }
            DraftCmd::UnpublishUnsigned { pack, data, base_url, out } => {
                let exp = export_unsigned_unpublish(&pack, &data, &base_url, &current_user())?;
                let dest = out.unwrap_or_else(|| PathBuf::from(&exp.filename));
                atomic_write_json(&dest, &exp.proposal)?;
                println!("Wrote unsigned unpublish proposal {} — sign with `packsync-srv sign {}`", dest.display(), dest.display());
                Ok(())
            }
        },
        Commands::Tokens { sub } => match sub {
            TokensCmd::List { data, user, sub: sub_filter } => {
                let conn = open_local_db(&data)?;
                let now = chrono::Utc::now().timestamp();
                let mut stmt = conn
                    .prepare("SELECT id, sub, user, label, expires_at FROM cli_tokens WHERE expires_at > ?1 AND revoked_at IS NULL ORDER BY created_at DESC")
                    .map_err(|e| format!("query cli_tokens: {e}"))?;
                let rows = stmt
                    .query_map(params![now], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?;
                let mut found = 0;
                for row in rows.flatten() {
                    let user_ok = user.as_deref().map(|u| u.eq_ignore_ascii_case(&row.2)).unwrap_or(true);
                    let sub_ok = sub_filter
                        .as_deref()
                        .map(|s| row.1.as_deref() == Some(s))
                        .unwrap_or(true);
                    if user_ok && sub_ok {
                        println!(
                            "{}  user:{:<14}  sub:{:<16}  label:{:<18}  expires_unix:{}",
                            row.0,
                            row.2,
                            row.1.as_deref().unwrap_or("-"),
                            row.3,
                            row.4
                        );
                        found += 1;
                    }
                }
                if found == 0 {
                    println!("No active CLI tokens.");
                }
                Ok(())
            }
            TokensCmd::Revoke { id, user, sub: sub_filter, data } => {
                let conn = open_local_db(&data)?;
                let now = chrono::Utc::now().timestamp();
                if let Some(s) = sub_filter {
                    let n = conn
                        .execute(
                            "UPDATE cli_tokens SET revoked_at = ?1 WHERE sub = ?2 AND revoked_at IS NULL AND expires_at > ?1",
                            params![now, s],
                        )
                        .map_err(|e| format!("revoke tokens for sub '{s}': {e}"))?;
                    println!("Revoked {n} active CLI token(s) for sub '{s}'");
                    Ok(())
                } else if let Some(u) = user {
                    let n = conn
                        .execute(
                            "UPDATE cli_tokens SET revoked_at = ?1 WHERE user = ?2 COLLATE NOCASE AND revoked_at IS NULL AND expires_at > ?1",
                            params![now, u],
                        )
                        .map_err(|e| format!("revoke tokens for user '{u}': {e}"))?;
                    println!("Revoked {n} active CLI token(s) for user '{u}'");
                    Ok(())
                } else if let Some(tid) = id {
                    let n = conn
                        .execute(
                            "UPDATE cli_tokens SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL AND expires_at > ?1",
                            params![now, tid],
                        )
                        .map_err(|e| format!("revoke token: {e}"))?;
                    if n > 0 {
                        println!("Revoked CLI token {tid}");
                        Ok(())
                    } else {
                        Err(format!("active token '{tid}' not found"))
                    }
                } else {
                    Err("specify a token ID, --user <username>, or --sub <subject>".into())
                }
            }
        },
        Commands::Sessions { sub } => match sub {
            SessionsCmd::List { data, user, sub: sub_filter } => {
                let conn = open_local_db(&data)?;
                let now = chrono::Utc::now().timestamp();
                let mut stmt = conn
                    .prepare("SELECT sid, sub, user, created_at, expires_at FROM sessions WHERE expires_at > ?1 ORDER BY created_at DESC")
                    .map_err(|e| format!("query sessions: {e}"))?;
                let rows = stmt
                    .query_map(params![now], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Option<String>>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| e.to_string())?;
                let mut found = 0;
                for row in rows.flatten() {
                    let user_ok = user.as_deref().map(|u| u.eq_ignore_ascii_case(&row.2)).unwrap_or(true);
                    let sub_ok = sub_filter
                        .as_deref()
                        .map(|s| row.1.as_deref() == Some(s))
                        .unwrap_or(true);
                    if user_ok && sub_ok {
                        println!(
                            "{}  user:{:<14}  sub:{:<16}  created_unix:{}  expires_unix:{}",
                            row.0,
                            row.2,
                            row.1.as_deref().unwrap_or("-"),
                            row.3,
                            row.4
                        );
                        found += 1;
                    }
                }
                if found == 0 {
                    println!("No active web sessions.");
                }
                Ok(())
            }
            SessionsCmd::Revoke { sid, user, sub: sub_filter, with_tokens, data } => {
                let conn = open_local_db(&data)?;
                let now = chrono::Utc::now().timestamp();
                if let Some(s) = sub_filter {
                    let n = conn
                        .execute("DELETE FROM sessions WHERE sub = ?1", params![s])
                        .map_err(|e| format!("revoke sessions for sub '{s}': {e}"))?;
                    if with_tokens {
                        let nt = conn
                            .execute(
                                "UPDATE cli_tokens SET revoked_at = ?1 WHERE sub = ?2 AND revoked_at IS NULL AND expires_at > ?1",
                                params![now, s],
                            )
                            .map_err(|e| format!("revoke CLI tokens for sub '{s}': {e}"))?;
                        println!("Revoked {n} active web session(s) and {nt} CLI token(s) for sub '{s}'");
                    } else {
                        println!("Revoked {n} active web session(s) for sub '{s}'");
                    }
                    Ok(())
                } else if let Some(u) = user {
                    let n = conn
                        .execute("DELETE FROM sessions WHERE user = ?1 COLLATE NOCASE", params![u])
                        .map_err(|e| format!("revoke sessions for user '{u}': {e}"))?;
                    if with_tokens {
                        let nt = conn
                            .execute(
                                "UPDATE cli_tokens SET revoked_at = ?1 WHERE user = ?2 COLLATE NOCASE AND revoked_at IS NULL AND expires_at > ?1",
                                params![now, u],
                            )
                            .map_err(|e| format!("revoke CLI tokens for user '{u}': {e}"))?;
                        println!("Revoked {n} active web session(s) and {nt} CLI token(s) for user '{u}'");
                    } else {
                        println!("Revoked {n} active web session(s) for user '{u}'");
                    }
                    Ok(())
                } else if let Some(id) = sid {
                    let n = conn
                        .execute("DELETE FROM sessions WHERE sid = ?1", params![id])
                        .map_err(|e| format!("revoke session '{id}': {e}"))?;
                    if n > 0 {
                        println!("Revoked web session {id}");
                        Ok(())
                    } else {
                        Err(format!("session '{id}' not found"))
                    }
                } else {
                    Err("specify a session ID, --user <username>, or --sub <subject>".into())
                }
            }
        },
        Commands::Audit { data, limit, json } => {
            let path = data.join("publish.log");
            if !path.is_file() {
                println!("No audit log at {}", path.display());
                return Ok(());
            }
            let raw = fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let mut entries: Vec<Value> = raw
                .lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                .collect();
            entries.reverse();
            entries.truncate(limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&entries).unwrap());
            } else {
                for e in entries {
                    let ts = e.get("timestamp").and_then(Value::as_str).unwrap_or("");
                    let u = e.get("user").and_then(Value::as_str).unwrap_or("");
                    let act = e.get("action").and_then(Value::as_str).unwrap_or("");
                    let kids: Vec<&str> = e
                        .get("key_ids")
                        .and_then(Value::as_array)
                        .map(|a| a.iter().filter_map(Value::as_str).map(|s| &s[..s.len().min(12)]).collect())
                        .unwrap_or_default();
                    let idx_rev = e
                        .get("details")
                        .and_then(|d| d.get("index_revision"))
                        .and_then(Value::as_u64)
                        .map(|r| format!("index rev {r}"))
                        .unwrap_or_default();
                    println!(
                        "{}  {:<12}  {:<16}  keys:[{}]  {}",
                        builder::sanitize_terminal_str(ts),
                        builder::sanitize_terminal_str(u),
                        builder::sanitize_terminal_str(act),
                        kids.iter().map(|k| builder::sanitize_terminal_str(k)).collect::<Vec<_>>().join(","),
                        builder::sanitize_terminal_str(&idx_rev)
                    );
                }
            }
            Ok(())
        }
        Commands::Resign {
            data,
            key,
            extra_keys,
            root_keys,
            expires_days,
            insecure_dev,
            passphrase_env,
            passphrase_file,
        } => {
            let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = load_local_dynamic_keys(&data, root_keys.as_deref(), insecure_dev)?;
            run_resign(&data, &refs, trusted.as_deref(), expires_days)
        }
        Commands::Unpublish {
            pack,
            data,
            key,
            root_keys,
            insecure_dev,
            passphrase_env,
            passphrase_file,
        } => {
            let loaded = load_keys(&key, &[], passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
            let trusted = load_local_dynamic_keys(&data, root_keys.as_deref(), insecure_dev)?;
            run_unpublish(&data, &pack, &refs, trusted.as_deref())
        }
        Commands::Root { sub } => match sub {
            RootCmd::Init {
                origin,
                threshold,
                pub_keys,
                key,
                extra_keys,
                out,
                raw_out,
                insecure_dev,
                passphrase_env,
                passphrase_file,
            } => {
                let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
                let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
                client_trust::run_root_init(client_trust::RootInitOptions {
                    origin,
                    threshold,
                    pub_files: pub_keys,
                    signers: refs,
                    out,
                    raw_envelope_out: raw_out,
                    insecure_dev,
                })
            }
            RootCmd::Propose {
                server,
                current_root,
                root_keys,
                trust_cache,
                trust_on_first_use,
                replace_key,
                with,
                add_pubs,
                remove_keys,
                threshold,
                key,
                extra_keys,
                out,
                insecure_dev,
                passphrase_env,
                passphrase_file,
            } => {
                let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
                let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
                client_trust::run_root_propose(client_trust::RootProposeOptions {
                    server,
                    current_root,
                    root_keys,
                    trust_cache,
                    trust_on_first_use,
                    replace_key,
                    with_pub: with,
                    add_pubs,
                    remove_keys,
                    threshold,
                    signers: refs,
                    out,
                    insecure_dev,
                })
            }
        },
        Commands::Keyset { sub } => match sub {
            KeysetCmd::Propose {
                server,
                origin,
                current_keys,
                root_keys,
                trust_cache,
                trust_on_first_use,
                add_pubs,
                roles,
                packs,
                principals,
                allow_non_sub_principal,
                revoke,
                revision,
                client_threshold,
                pack_threshold,
                index_threshold,
                expires_days,
                key,
                extra_keys,
                out,
                insecure_dev,
                passphrase_env,
                passphrase_file,
            } => {
                let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
                let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
                client_trust::run_keyset_propose(client_trust::KeysetProposeOptions {
                    server,
                    origin,
                    current_keys,
                    root_keys,
                    trust_cache,
                    trust_on_first_use,
                    add_pubs,
                    roles,
                    packs,
                    principals,
                    allow_non_sub_principals: allow_non_sub_principal,
                    revoke,
                    revision_override: revision,
                    client_threshold,
                    pack_threshold,
                    index_threshold,
                    expires_days,
                    signers: refs,
                    out,
                    insecure_dev,
                })
            }
        },
        Commands::Client { sub } => match sub {
            ClientCmd::Propose {
                core_jar,
                version,
                min_java,
                expires_days,
                notes,
                server,
                origin,
                root_keys,
                trust_cache,
                trust_on_first_use,
                revision,
                no_embed_jar,
                key,
                extra_keys,
                out,
                insecure_dev,
                passphrase_env,
                passphrase_file,
            } => {
                let loaded = load_keys(&key, &extra_keys, passphrase_env.as_deref(), passphrase_file.as_deref())?;
                let refs: Vec<&HybridKeyPair> = loaded.iter().collect();
                client_trust::run_client_propose(client_trust::ClientProposeOptions {
                    core_jar,
                    version,
                    min_java,
                    expires_days,
                    notes,
                    server,
                    origin,
                    root_keys,
                    trust_cache,
                    trust_on_first_use,
                    revision_override: revision,
                    embed_jar: !no_embed_jar,
                    signers: refs,
                    out,
                    insecure_dev,
                })
            }
        },
        Commands::Trust { sub } => match sub {
            TrustCmd::Init {
                server,
                root_keys,
                trust_cache,
                trust_on_first_use,
                insecure_dev,
            } => client_trust::run_trust_init(&client_trust::TrustSyncOptions {
                server_origin: server,
                root_keys,
                trust_cache,
                trust_on_first_use,
                interactive: true,
                insecure_dev,
            }),
            TrustCmd::Sync {
                server,
                trust_cache,
                insecure_dev,
            } => client_trust::run_trust_init(&client_trust::TrustSyncOptions {
                server_origin: server,
                root_keys: None,
                trust_cache,
                trust_on_first_use: false,
                interactive: true,
                insecure_dev,
            }),
            TrustCmd::Status {
                server,
                trust_cache,
                insecure_dev,
            } => client_trust::run_trust_status(trust_cache.as_deref(), server.as_deref(), insecure_dev),
        },
        Commands::Cosign {
            input,
            out,
            raw_out,
            key,
            push,
            server,
            root_keys,
            trust_cache,
            trust_on_first_use,
            token,
            token_env,
            yes,
            insecure_dev,
            passphrase_env,
            passphrase_file,
        } => {
            let loaded = load_keys(&key, &[], passphrase_env.as_deref(), passphrase_file.as_deref())?;
            let tok = resolve_token(token, token_env)?;
            client_trust::run_cosign(client_trust::CosignOptions {
                input,
                out,
                raw_envelope_out: raw_out,
                signer: &loaded[0],
                push,
                server,
                root_keys,
                trust_cache,
                trust_on_first_use,
                token: tok,
                yes,
                insecure_dev,
            })
        }
        Commands::Verify {
            data,
            root_keys,
            insecure_dev,
        } => run_verify(&data, root_keys.as_deref(), insecure_dev),
        Commands::Gc {
            data,
            grace_secs,
            dry_run,
            history_keep_last,
            history_keep_days,
        } => run_gc_with_retention(
            &data,
            grace_secs,
            dry_run,
            versioning::HistoryRetentionPolicy {
                keep_last: history_keep_last,
                keep_days: history_keep_days,
            },
        ),
        Commands::History { cmd } => run_history_cmd(cmd),
        Commands::Serve {
            data,
            listen,
            public_url,
            root_keys,
            oidc_issuer,
            oidc_client_id,
            oidc_client_secret,
            oidc_client_secret_file,
            oidc_required_group,
            oidc_groups_claim,
            session_secret,
            session_secret_file,
            key_bindings,
            max_draft_blob_bytes,
            max_tmp_bytes,
            trust_proxy,
            trusted_proxies,
            auth_rate_limit,
            admin_rate_limit,
            cli_token_retention_days,
            insecure_dev,
        } => {
            #[cfg(unix)]
            unsafe {
                // Ensure newly created SQLite -wal/-shm sidecars and temporary files are owner-only (0600/0700)
                libc::umask(0o077);
            }
            let public_origin = public_url.as_deref().and_then(storage::canonical_origin_key);
            let parsed_trusted_proxies = http::parse_trusted_proxies(trusted_proxies.as_deref())?;
            if let Some(ref rk) = root_keys {
                if !rk.is_file() {
                    return Err(format!(
                        "configured PACKSYNC_ROOT_KEYS / --root-keys file does not exist: {}",
                        rk.display()
                    ));
                }
                let pinned = client_trust::load_pinned_root_file(rk, insecure_dev)
                    .map_err(|e| format!("invalid PACKSYNC_ROOT_KEYS ({}): {e}", rk.display()))?;
                if let Some(ref orig) = public_origin
                    && pinned.payload.origin != *orig
                {
                    return Err(format!(
                        "PACKSYNC_ROOT_KEYS origin '{}' does not match PUBLIC_BASE_URL origin '{orig}'",
                        pinned.payload.origin
                    ));
                }
            }
            let oidc_client_secret = resolve_secret_opt(
                oidc_client_secret,
                oidc_client_secret_file,
                "OIDC_CLIENT_SECRET",
            )?;
            let session_secret =
                resolve_secret_opt(session_secret, session_secret_file, "SESSION_SECRET")?;

            let _ = storage::cleanup_stale_tmp(&data, storage::MIN_GC_GRACE_SECS);
            let auth = if let Some(issuer) = oidc_issuer {
                let issuer_parsed = validate::validate_https_only_url(&issuer, insecure_dev)
                    .map_err(|e| format!("unsafe OIDC_ISSUER_URL: {e}"))?;
                let issuer = issuer_parsed.as_str().trim_end_matches('/').to_string();
                let client_id = oidc_client_id
                    .ok_or_else(|| "OIDC_CLIENT_ID / --oidc-client-id is required when OIDC is enabled".to_string())?;
                let pub_url = public_url
                    .ok_or_else(|| "PUBLIC_BASE_URL / --public-url is required when OIDC is enabled (for /auth/callback)".to_string())?;
                let pub_url = validate::validate_https_only_url(&pub_url, insecure_dev)
                    .map_err(|e| format!("unsafe PUBLIC_BASE_URL: {e}"))?
                    .as_str()
                    .trim_end_matches('/')
                    .to_string();
                if oidc_required_group.trim().is_empty() {
                    return Err("OIDC_REQUIRED_GROUP / --oidc-required-group must not be empty (failing closed)".into());
                }
                if !insecure_dev {
                    match session_secret.as_deref().map(str::trim) {
                        Some(sec) if sec.len() >= 32 => {}
                        _ => {
                            return Err("SESSION_SECRET (or SESSION_SECRET_FILE) must be set to at least 32 characters in production (e.g. `openssl rand -hex 32`)".into());
                        }
                    }
                    if root_keys.is_none() {
                        return Err(
                            "PACKSYNC_ROOT_KEYS / --root-keys is required in production (initialize Root v1 with `packsync-srv root init`, mount packsync-root.json read-only, and set PACKSYNC_ROOT_KEYS=/config/packsync-root.json; or pass --insecure-dev for local testing)"
                                .into(),
                        );
                    }
                }
                let bindings = AuthManager::parse_key_bindings(key_bindings.as_deref())?;
                let dyn_keyset = client_trust::load_verified_keyset_only(
                    &data,
                    root_keys.as_deref(),
                    public_origin.as_deref(),
                    false,
                    insecure_dev,
                )
                .ok()
                .flatten();
                let dyn_keys: Vec<HybridPublicKey> = dyn_keyset
                    .as_ref()
                    .map(|ks| ks.keys.iter().map(|(_, pk)| pk.clone()).collect())
                    .unwrap_or_default();
                if let Some(ref ks) = dyn_keyset
                    && ks.has_signed_principals()
                    && !bindings.is_empty()
                {
                    eprintln!(
                        "INFO: signed /client/keys.json (rev {}) defines 'principals' bindings, which supersede legacy PACKSYNC_KEY_BINDINGS",
                        ks.payload.revision
                    );
                }
                let check_pool: &[HybridPublicKey] = &dyn_keys;
                for (principal, kid) in &bindings {
                    if !principal.starts_with("sub:") && !principal.starts_with("user:") {
                        eprintln!(
                            "WARNING: PACKSYNC_KEY_BINDINGS entry '{principal}' has no 'sub:' or 'user:' prefix; \
                             prefer 'sub:<authentik_sub>=<key_id>' to bind strictly to immutable OIDC subjects"
                        );
                    }
                    if kid.len() != 32 || !kid.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
                        return Err(format!(
                            "PACKSYNC_KEY_BINDINGS: invalid key_id '{kid}' for '{principal}' (expected 32 lowercase hex chars)"
                        ));
                    }
                    if !check_pool.is_empty() && !check_pool.iter().any(|k| k.key_id == *kid) {
                        eprintln!(
                            "WARNING: PACKSYNC_KEY_BINDINGS bound key_id '{kid}' for '{principal}' is not present in active trusted keys \
                             (may have been rotated out via /client/keys.json; move bindings to signed keys.json 'principals' or update .env)"
                        );
                    }
                }
                if data.join(storage::DRAFT_BLOBS_DIR).is_dir() {
                    let _ = storage::ensure_private_dir(&data.join(storage::DRAFT_BLOBS_DIR));
                }
                for private_file in ["publish.log", ".gc-state.json"] {
                    let pf = data.join(private_file);
                    if pf.is_file() {
                        storage::set_mode_0600(&pf);
                    }
                }
                let session_key = AuthManager::derive_session_key(session_secret.as_deref());
                Some(AuthManager::new(
                    OidcConfig {
                        issuer_url: issuer,
                        client_id,
                        client_secret: oidc_client_secret,
                        required_group: oidc_required_group,
                        groups_claim: oidc_groups_claim,
                        public_base_url: pub_url,
                        session_key,
                        insecure_dev,
                        key_bindings: bindings,
                        cli_token_retention_days,
                    },
                    &data.join(".packsync.db"),
                )?)
            } else {
                None
            };
            run_serve(ServeConfig {
                data_dir: data,
                listen,
                auth,
                pinned_root_path: root_keys,
                public_origin,
                max_draft_blob_bytes,
                max_tmp_bytes,
                trust_proxy,
                trusted_proxies: parsed_trusted_proxies,
                auth_rate_limit_per_min: auth_rate_limit,
                admin_rate_limit_per_min: admin_rate_limit,
                insecure_dev,
            })
        }
        Commands::Healthcheck { url } => {
            let parsed = url::Url::parse(&url).map_err(|e| format!("invalid healthcheck URL '{url}': {e}"))?;
            let host = parsed.host_str().unwrap_or("");
            if parsed.scheme() != "http"
                || !(host == "127.0.0.1" || host.eq_ignore_ascii_case("localhost") || host == "[::1]" || host == "::1")
            {
                return Err("healthcheck URL must target local loopback http://127.0.0.1/...".into());
            }
            let agent = ureq::Agent::new_with_config(
                ureq::Agent::config_builder()
                    .timeout_global(Some(std::time::Duration::from_secs(3)))
                    .http_status_as_error(false)
                    .max_redirects(0)
                    .build(),
            );
            let resp = agent
                .get(&url)
                .call()
                .map_err(|e| format!("healthcheck failed ({url}): {e}"))?;
            if resp.status().as_u16() == 200 {
                Ok(())
            } else {
                Err(format!("healthcheck unhealthy: HTTP {}", resp.status().as_u16()))
            }
        }
        Commands::Example { dest } => run_example(&dest),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ERROR: {e}");
        std::process::exit(1);
    }
}

fn seed_cli_if_needed(conn: &rusqlite::Connection, data: &Path) -> Result<(), String> {
    if versioning::has_unseeded_live_packs(conn, data) {
        let _lock = PublishLock::acquire(data)?;
        let _ = versioning::ensure_live_packs_seeded_with_conn(conn, data)?;
    }
    Ok(())
}

fn run_history_cmd(cmd: HistoryCmd) -> Result<(), String> {
    match cmd {
        HistoryCmd::Seed { data } => {
            let _lock = PublishLock::acquire(&data)?;
            let n = versioning::ensure_live_packs_seeded(&data)?;
            println!("Seeded {n} live pack(s) into version history");
            Ok(())
        }
        HistoryCmd::Packs { data, json } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let packs = versioning::list_versioned_packs(&conn, &data)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&packs).unwrap());
            } else if packs.is_empty() {
                println!("No versioned packs found.");
            } else {
                for p in packs {
                    let rev = p
                        .main_published_rev
                        .map(|r| format!("rev {r}"))
                        .unwrap_or_else(|| "unpublished".into());
                    println!(
                        "{:<24} {:<10} {} commits, {} branches, {} tags (variants: {})",
                        p.pack,
                        rev,
                        p.commits_count,
                        p.branches_count,
                        p.tags_count,
                        if p.live_variants.is_empty() {
                            "-".into()
                        } else {
                            p.live_variants.join(",")
                        }
                    );
                }
            }
            Ok(())
        }
        HistoryCmd::Refs { pack, data, json } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let refs = versioning::list_pack_refs(&conn, &data, &pack)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&refs).unwrap());
            } else {
                println!("Branches ({}):", refs.branches.len());
                for b in refs.branches {
                    let pv = b
                        .published_variant
                        .as_deref()
                        .map(|v| format!(" [live variant: {v}]"))
                        .unwrap_or_default();
                    let ab = if b.is_main {
                        String::new()
                    } else {
                        format!(" (+{} / -{} vs main)", b.ahead_of_main, b.behind_main)
                    };
                    println!("  {:<20} {}{}{}  {}", b.name, b.short_id, pv, ab, b.head_message);
                }
                if !refs.tags.is_empty() {
                    println!("Tags ({}):", refs.tags.len());
                    for t in refs.tags {
                        println!("  {:<20} {}  {}", t.name, t.short_id, t.message);
                    }
                }
            }
            Ok(())
        }
        HistoryCmd::Log {
            pack,
            rev_ref,
            limit,
            offset,
            data,
            json,
        } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let log = versioning::get_commit_log(
                &conn,
                &data,
                &pack,
                Some(&rev_ref),
                limit,
                offset,
                versioning::HistoryRetentionPolicy::from_env(),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&log).unwrap());
            } else if log.commits.is_empty() {
                println!("No commits found for {pack}@{rev_ref}.");
            } else {
                for c in log.commits {
                    let refs_str = if c.refs.is_empty() {
                        String::new()
                    } else {
                        let names: Vec<String> = c
                            .refs
                            .iter()
                            .map(|r| {
                                if r.ref_type == "tag" {
                                    format!("tag:{}", r.name)
                                } else {
                                    r.name.clone()
                                }
                            })
                            .collect();
                        format!(" ({})", names.join(", "))
                    };
                    let rev_str = c
                        .published_rev
                        .map(|r| format!(" [rev {r}]"))
                        .unwrap_or_default();
                    let pin_str = if c.pinned { " [pinned]" } else { "" };
                    let blob_str = if c.blob_status.missing_local > 0 {
                        format!(" [archived: {} missing blobs]", c.blob_status.missing_local)
                    } else {
                        String::new()
                    };
                    println!(
                        "{}{}{}  [{}] by {} — {}{}{}",
                        c.short_id, refs_str, rev_str, c.kind, c.author, c.message, pin_str, blob_str
                    );
                }
            }
            Ok(())
        }
        HistoryCmd::Show {
            pack,
            rev,
            data,
            json,
        } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let detail = versioning::get_commit_detail(
                &conn,
                &data,
                &pack,
                &rev,
                versioning::HistoryRetentionPolicy::from_env(),
            )?;
            if json {
                println!("{}", serde_json::to_string_pretty(&detail).unwrap());
            } else {
                let c = &detail.commit;
                println!("commit {}", c.commit_id);
                println!("Pack:    {} ({} files, {} bytes)", c.pack, c.file_count, c.total_bytes);
                println!("Kind:    {}", c.kind);
                println!("Author:  {}", c.author);
                if let Some(r) = c.published_rev {
                    println!("Rev:     {r}");
                }
                if let Some(ref rf) = c.restored_from {
                    println!("Restore: from {rf}");
                }
                println!("Message: {}", c.message);
                println!(
                    "Blobs:   {}/{} local present (protected_by_gc={}, restorable={})",
                    c.blob_status.present_local,
                    c.blob_status.total_local,
                    c.blob_status.protected_by_gc,
                    c.blob_status.restorable
                );
                if let Some(ref d) = detail.diff_vs_parent {
                    println!(
                        "Diff:    +{} added, ⇄{} replaced, ~{} updated, -{} removed ({} meta changes)",
                        d.base_files.added.len(),
                        d.base_files.replaced.len(),
                        d.base_files.updated.len(),
                        d.base_files.removed.len(),
                        d.meta_changes.len()
                    );
                }
            }
            Ok(())
        }
        HistoryCmd::Diff {
            pack,
            from,
            to,
            data,
            json,
        } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let diff = versioning::diff_commits(&conn, &data, &pack, &from, &to)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff).unwrap());
            } else if !diff.has_changes {
                println!("No differences between {from} and {to}.");
            } else {
                for m in &diff.meta_changes {
                    println!("meta {}: {} -> {}", m.field, m.old, m.new);
                }
                for f in &diff.base_files.added {
                    println!("  + {}", f.path);
                }
                for r in &diff.base_files.replaced {
                    println!("  ⇄ {} -> {}", r.old_path, r.new_path);
                }
                for u in &diff.base_files.updated {
                    println!("  ~ {} ({} -> {} B)", u.path, u.old_size, u.new_size);
                }
                for f in &diff.base_files.removed {
                    println!("  - {}", f.path);
                }
            }
            Ok(())
        }
        HistoryCmd::BranchCreate {
            pack,
            branch,
            from,
            data,
        } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            let b = versioning::create_branch(&conn, &data, &pack, &branch, Some(&from), &current_user())?;
            println!("Created branch '{}' at {}", b.name, b.short_id);
            Ok(())
        }
        HistoryCmd::BranchDelete { pack, branch, data } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            if versioning::delete_branch(&conn, &pack, &branch)? {
                println!("Deleted branch '{branch}' on '{pack}'");
                Ok(())
            } else {
                Err(format!("branch '{branch}' not found on '{pack}'"))
            }
        }
        HistoryCmd::TagCreate {
            pack,
            tag,
            target,
            data,
        } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            let t = versioning::create_tag(&conn, &data, &pack, &tag, &target, &current_user())?;
            println!("Tagged '{}' -> {}", t.name, t.short_id);
            Ok(())
        }
        HistoryCmd::TagDelete { pack, tag, data } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            if versioning::delete_tag(&conn, &pack, &tag)? {
                println!("Deleted tag '{tag}' on '{pack}'");
                Ok(())
            } else {
                Err(format!("tag '{tag}' not found on '{pack}'"))
            }
        }
        HistoryCmd::Pin {
            pack,
            rev,
            unpin,
            data,
        } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            let c = versioning::set_commit_pinned(&conn, &data, &pack, &rev, !unpin)?;
            println!(
                "{} commit {} on '{pack}'",
                if c.pinned { "Pinned" } else { "Unpinned" },
                c.short_id
            );
            Ok(())
        }
        HistoryCmd::CommitDraft {
            pack,
            branch,
            message,
            create_branch,
            data,
            insecure_dev,
        } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            init_drafts_table(&conn)?;
            let draft = get_draft(&conn, &pack)?
                .ok_or_else(|| format!("no saved draft found for pack '{pack}'"))?;
            let c = versioning::commit_draft_to_branch(
                &conn,
                &data,
                &pack,
                &branch,
                &draft,
                &current_user(),
                &message,
                create_branch,
                insecure_dev,
            )?;
            println!("Committed {} on {pack}/{branch}: {}", c.short_id, c.message);
            Ok(())
        }
        HistoryCmd::RestoreBranch {
            pack,
            branch,
            target,
            message,
            allow_partial,
            data,
            insecure_dev,
        } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            let (c, warns) = versioning::restore_branch(
                &conn,
                &data,
                &pack,
                &branch,
                &target,
                &current_user(),
                message.as_deref(),
                allow_partial,
                insecure_dev,
            )?;
            for w in warns {
                eprintln!("warning: {w}");
            }
            println!("Restored branch '{branch}' -> new commit {} ({})", c.short_id, c.message);
            Ok(())
        }
        HistoryCmd::Merge {
            pack,
            source,
            into,
            message,
            strategy,
            data,
            insecure_dev,
        } => {
            let _lock = PublishLock::acquire(&data)?;
            let conn = versioning::open_versioning_db(&data)?;
            let strat = versioning::MergeStrategy::parse(Some(&strategy))?;
            let res = versioning::merge_into_branch(
                &conn,
                &data,
                &pack,
                &source,
                &into,
                &current_user(),
                message.as_deref(),
                strat,
                insecure_dev,
            )?;
            if !res.merged {
                for c in &res.conflicts {
                    eprintln!(
                        "CONFLICT [{}] {}: ours={:?} theirs={:?}",
                        c.kind, c.target, c.ours, c.theirs
                    );
                }
                return Err(format!("merge failed with {} conflict(s); re-run with --strategy ours|theirs", res.conflicts.len()));
            }
            if let Some(c) = res.new_commit {
                println!("Merged '{source}' into '{into}' -> {}", c.short_id);
            } else {
                println!("Branch '{into}' is already up to date with '{source}'.");
            }
            Ok(())
        }
        HistoryCmd::ExportRestore {
            pack,
            target,
            data,
            base_url,
            message,
            out,
            insecure_dev,
        } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let exp = versioning::export_unsigned_restore(
                &conn,
                &data,
                &pack,
                &target,
                &base_url,
                &current_user(),
                insecure_dev,
                message.as_deref(),
            )?;
            let dest = out.unwrap_or_else(|| PathBuf::from(&exp.filename));
            atomic_write_json(&dest, &exp.proposal)?;
            println!("Wrote unsigned restore proposal to {}", dest.display());
            Ok(())
        }
        HistoryCmd::ExportVariant {
            pack,
            source,
            variant,
            source_variant,
            data,
            base_url,
            message,
            out,
            insecure_dev,
        } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let exp = versioning::export_unsigned_branch_as_variant(
                &conn,
                &data,
                &pack,
                &source,
                source_variant.as_deref(),
                &variant,
                &base_url,
                &current_user(),
                insecure_dev,
                message.as_deref(),
            )?;
            let dest = out.unwrap_or_else(|| PathBuf::from(&exp.filename));
            atomic_write_json(&dest, &exp.proposal)?;
            println!(
                "Wrote unsigned branch-as-variant proposal ({pack}/{variant}) to {}",
                dest.display()
            );
            Ok(())
        }
        HistoryCmd::ExportMerge {
            pack,
            source,
            data,
            base_url,
            message,
            strategy,
            no_three_way,
            out,
            insecure_dev,
        } => {
            let conn = versioning::open_versioning_db(&data)?;
            seed_cli_if_needed(&conn, &data)?;
            let strat = versioning::MergeStrategy::parse(Some(&strategy))?;
            let (exp_opt, conflicts) = versioning::export_unsigned_publish_branch_to_main(
                &conn,
                &data,
                &pack,
                &source,
                &base_url,
                &current_user(),
                insecure_dev,
                message.as_deref(),
                !no_three_way,
                strat,
            )?;
            if !conflicts.is_empty() {
                for c in &conflicts {
                    eprintln!(
                        "CONFLICT [{}] {}: ours={:?} theirs={:?}",
                        c.kind, c.target, c.ours, c.theirs
                    );
                }
                return Err(format!("3-way merge into main has {} conflict(s); re-run with --strategy ours|theirs", conflicts.len()));
            }
            let exp = exp_opt.ok_or_else(|| "no proposal generated".to_string())?;
            let dest = out.unwrap_or_else(|| PathBuf::from(&exp.filename));
            atomic_write_json(&dest, &exp.proposal)?;
            println!("Wrote unsigned branch merge proposal to {}", dest.display());
            Ok(())
        }
        HistoryCmd::ExportRemoveVariant {
            pack,
            variant,
            data,
            base_url,
            out,
            insecure_dev,
        } => {
            let exp = versioning::export_unsigned_remove_variant(
                &data,
                &pack,
                &variant,
                &base_url,
                &current_user(),
                insecure_dev,
            )?;
            let dest = out.unwrap_or_else(|| PathBuf::from(&exp.filename));
            atomic_write_json(&dest, &exp.proposal)?;
            println!(
                "Wrote unsigned variant removal proposal ({pack}/{variant}) to {}",
                dest.display()
            );
            Ok(())
        }
    }
}
