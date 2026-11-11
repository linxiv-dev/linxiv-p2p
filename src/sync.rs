//! p2p-sync: iroh transport, share sessions, automerge sync (Phase 1),
//! beelay-over-iroh behind `sync-beelay` (Phase 3).

use std::{
    collections::HashMap,
    fmt,
    path::Path,
    str::FromStr,
    sync::{Arc, Mutex},
};

use automerge::{
    Automerge,
    sync::{self, SyncDoc},
};
use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    TransportAddr,
    endpoint::{Builder, Connection, RecvStream, SendStream, presets},
    protocol::{AcceptError, DynProtocolHandler, ProtocolHandler, Router},
};
use iroh_tickets::{ParseError, Ticket, endpoint::EndpointTicket};
use n0_error::{AnyError, Result, StackResultExt, StdResultExt, anyerr};

/// ALPN for linXiv project-sync sessions.
pub const ALPN: &[u8] = b"linxiv/sync/0";

/// ALPN for live sessions: the same automerge sync, on a stream that stays open.
pub const LIVE_ALPN: &[u8] = b"linxiv/live/0";

/// Idle live sessions send an empty frame this often, well inside
/// [`RECV_TIMEOUT`], so a silent peer reads as a dead one.
const LIVE_KEEPALIVE: std::time::Duration = std::time::Duration::from_secs(15);

/// Live frames lead with a tag byte: a sync message, or an ephemeral one.
const LIVE_SYNC: u8 = 0;
const LIVE_EPHEMERAL: u8 = 1;

/// Largest ephemeral payload relayed; bigger ones are dropped on receipt.
/// Sealed document sync rides this lane and splits itself to fit.
pub(crate) const MAX_EPHEMERAL: usize = 64 * 1024;

/// An ephemeral message on a project's live sessions: never stored, never
/// merged. Presence and cursors ride here.
#[derive(Debug, Clone)]
pub struct LiveMessage {
    pub project_id: String,
    pub bytes: Arc<[u8]>,
    // Session it arrived on; 0 for one sent from this node.
    origin: u64,
}

impl LiveMessage {
    /// True when a peer sent it, false for this node's own [`ShareNode::live_send`].
    pub fn is_remote(&self) -> bool {
        self.origin != 0
    }

    /// The session it arrived on (see [`ShareNode::live_sessions`]); 0 when local.
    pub fn session(&self) -> u64 {
        self.origin
    }
}

/// One open live session, as [`ShareNode::live_sessions`] reports it.
#[derive(Debug, Clone)]
pub struct LiveSession {
    pub id: u64,
    pub since: std::time::Instant,
    /// The peer dialed us; false for our own dial to a host.
    pub inbound: bool,
}

#[derive(Debug)]
struct SessionEntry {
    project: String,
    since: std::time::Instant,
    inbound: bool,
    kick: Arc<tokio::sync::Notify>,
}

// vendor-edit: connection close code the host sends for an unknown/denied
// project, so join() can tell a refusal from a transport failure.
pub(crate) const REFUSED_CODE: u32 = 1;

/// Close code for a live session the host ended on purpose: the peer is no
/// longer welcome on this project, and should not simply dial back.
pub(crate) const KICKED_CODE: u32 = 2;

/// How long a kicked endpoint is turned away at the door.
const KICK_BAN: std::time::Duration = std::time::Duration::from_secs(60);

/// Largest accepted sync frame.
//Chosen limitation: 64 MiB cap on untrusted frame lengths; raise if project docs outgrow it.
const MAX_FRAME: u64 = 64 * 1024 * 1024;

/// Deadline for one complete frame to arrive. Bounds both the silent peer and
/// the slow-trickle peer — without it an attacker's declared-but-never-sent
/// frame pins its buffer (up to [`MAX_FRAME`]) and the handler task forever.
pub(crate) const RECV_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Cap on lockstep rounds per sync session; convergence takes a handful, so a
/// peer still exchanging traffic after this many rounds is never converging.
pub(crate) const MAX_SYNC_ROUNDS: usize = 10_000;

// --- device identity -------------------------------------------------------

/// Persistent device identity: an iroh secret key stored on disk. The derived
/// [`EndpointId`] is the device's share identity.
#[derive(Debug, Clone)]
pub struct DeviceIdentity {
    secret: SecretKey,
}

impl DeviceIdentity {
    /// Loads the key at `path`, generating and persisting a new one if the file
    /// doesn't exist yet. Same path always yields the same [`EndpointId`].
    pub fn load_or_generate(path: impl AsRef<Path>) -> std::io::Result<Self> {
        Self::load_or_generate_at(path.as_ref(), None)
    }

    // DEK-wrapped device key at rest (write-enforcement spec §8).
    /// Like [`Self::load_or_generate`]; `Some(dek)` AEAD-wraps the key file
    /// (XChaCha20-Poly1305), migrating legacy plaintext once. A missing/wrong DEK
    /// fails with an `io::Error` whose source downcasts to [`KeyStoreError`].
    #[cfg(feature = "encrypted-store")]
    pub fn load_or_generate_with_dek(
        path: impl AsRef<Path>,
        dek: Option<&[u8; 32]>,
    ) -> std::io::Result<Self> {
        Self::load_or_generate_at(path.as_ref(), dek)
    }

    fn load_or_generate_at(path: &Path, dek: Option<&[u8; 32]>) -> std::io::Result<Self> {
        let seed = load_or_generate_seed(path, dek, || SecretKey::generate().to_bytes())?;
        Ok(Self {
            secret: SecretKey::from_bytes(&seed),
        })
    }

    /// This device's share identity.
    pub fn endpoint_id(&self) -> EndpointId {
        self.secret.public()
    }

    /// The raw secret, for crate-internal signing (device binding).
    #[cfg(feature = "auth-keyhive")]
    pub(crate) fn secret(&self) -> &SecretKey {
        &self.secret
    }
}

#[cfg(unix)]
pub(crate) fn write_key(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    // private key: owner-only, and create_new so a concurrent generator errors
    // instead of silently clobbering.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)
}

#[cfg(not(unix))]
pub(crate) fn write_key(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)
}

// vendor-edit: shared 32-byte seed-file store — device.key and the keyhive
// auth key use the same sealed format and legacy-plaintext migration.
/// Loads the 32-byte seed at `path`, creating it via `generate` when absent. With
/// `Some(dek)` the file is AEAD-wrapped (legacy plaintext migrates once); a
/// missing/wrong DEK fails with an `io::Error` downcasting to [`KeyStoreError`].
/// `_dek` is only read under `encrypted-store` (underscore keeps other builds warning-free).
pub(crate) fn load_or_generate_seed(
    path: &Path,
    _dek: Option<&[u8; 32]>,
    generate: impl FnOnce() -> [u8; 32],
) -> std::io::Result<[u8; 32]> {
    if path.exists() {
        let bytes = std::fs::read(path)?;
        #[cfg(feature = "encrypted-store")]
        if let Some(sealed) = bytes.strip_prefix(DEVICE_KEY_MAGIC) {
            let dek = _dek.ok_or(KeyStoreError::Locked)?;
            return unseal(dek, sealed)?.as_slice().try_into().map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("decrypted key file {} is not 32 bytes", path.display()),
                )
            });
        }
        let seed: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("key file {} is not 32 bytes", path.display()),
            )
        })?;
        // legacy plaintext + DEK: rewrite encrypted once, tmp+rename so a
        // crash cannot lose the identity. No dir fsync — a lost rename
        // just leaves the plaintext file to re-migrate next run.
        #[cfg(feature = "encrypted-store")]
        if let Some(dek) = _dek {
            let mut tmp = path.as_os_str().to_owned();
            tmp.push(".tmp");
            let tmp = std::path::PathBuf::from(tmp);
            write_private(&tmp, &seal_device_key(dek, &seed)).and_then(|f| f.sync_all())?;
            std::fs::rename(&tmp, path)?;
        }
        Ok(seed)
    } else {
        let seed = generate();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        #[cfg(feature = "encrypted-store")]
        let file_bytes = match _dek {
            Some(dek) => seal_device_key(dek, &seed),
            None => seed.to_vec(),
        };
        #[cfg(not(feature = "encrypted-store"))]
        let file_bytes = seed;
        write_key(path, &file_bytes)?;
        Ok(seed)
    }
}

// --- encrypted key store (write-enforcement spec §8) -------------------------

// vendor-edit: DEK-wrapped secrets at rest. The 32-byte DEK comes from the
// app (OS keychain); this layer only seals/unseals bytes with it.

/// Magic prefix of an encrypted `device.key`; absence = legacy plaintext
/// (a bare 32-byte seed).
#[cfg(feature = "encrypted-store")]
const DEVICE_KEY_MAGIC: &[u8] = b"linxiv/enc-key/v1";

/// Typed encrypted-store failure, surfaced as the `io::Error` source (device key)
/// or the direct [`AnyError`] payload (keyhive state) so callers can downcast it.
#[cfg(feature = "encrypted-store")]
#[derive(Debug, PartialEq, Eq)]
pub enum KeyStoreError {
    /// The file on disk is encrypted but no DEK was supplied.
    Locked,
    /// The supplied DEK does not decrypt the file (or the file is corrupt).
    WrongDek,
}

#[cfg(feature = "encrypted-store")]
impl fmt::Display for KeyStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyStoreError::Locked => f.write_str("key store is encrypted; a DEK is required"),
            KeyStoreError::WrongDek => {
                f.write_str("key store did not decrypt: wrong DEK or corrupted file")
            }
        }
    }
}

#[cfg(feature = "encrypted-store")]
impl std::error::Error for KeyStoreError {}

#[cfg(feature = "encrypted-store")]
impl From<KeyStoreError> for std::io::Error {
    fn from(e: KeyStoreError) -> Self {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e)
    }
}

/// AEAD-wraps `plaintext` under `dek`: XChaCha20-Poly1305 with a random
/// 24-byte nonce prepended, so there is no nonce-reuse bookkeeping.
#[cfg(feature = "encrypted-store")]
pub(crate) fn seal(dek: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    use chacha20poly1305::{
        XChaCha20Poly1305,
        aead::{Aead as _, AeadCore as _, KeyInit as _, OsRng},
    };
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut out = nonce.to_vec();
    out.extend(
        XChaCha20Poly1305::new(dek.into())
            .encrypt(&nonce, plaintext)
            .expect("XChaCha20-Poly1305 encryption cannot fail"),
    );
    out
}

/// Inverse of [`seal`]. Any failure (truncated input, tampered ciphertext,
/// wrong key) is [`KeyStoreError::WrongDek`].
#[cfg(feature = "encrypted-store")]
pub(crate) fn unseal(dek: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead as _, KeyInit as _},
    };
    let (nonce, ciphertext) = sealed.split_at_checked(24).ok_or(KeyStoreError::WrongDek)?;
    XChaCha20Poly1305::new(dek.into())
        .decrypt(XNonce::from_slice(nonce), ciphertext)
        .map_err(|_| KeyStoreError::WrongDek)
}

/// The encrypted `device.key` file image: magic prefix + [`seal`] output.
#[cfg(feature = "encrypted-store")]
fn seal_device_key(dek: &[u8; 32], seed: &[u8; 32]) -> Vec<u8> {
    let mut out = DEVICE_KEY_MAGIC.to_vec();
    out.extend(seal(dek, seed));
    out
}

// vendor-edit: like write_key but overwrites (any stale tmp left by a
// crashed persist included). For files carrying secret key material.
// Returns the open handle so the caller can fsync before rename. Lives here
// (not auth.rs) so the device-key migration can use it too; auth-keyhive
// implies encrypted-store, so it is always available to the auth module.
#[cfg(all(unix, feature = "encrypted-store"))]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<std::fs::File> {
    use std::{io::Write as _, os::unix::fs::OpenOptionsExt as _};
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    Ok(f)
}

#[cfg(all(not(unix), feature = "encrypted-store"))]
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<std::fs::File> {
    use std::io::Write as _;
    let mut f = std::fs::File::create(path)?;
    f.write_all(bytes)?;
    Ok(f)
}

// --- access check ------------------------------------------------------------

/// Callback consulted before serving a project sync: `(peer, project_id) -> allowed?`.
/// Deliberately keyhive-free; the `auth` module builds one from its membership state.
pub type AccessCheckFn = Arc<dyn Fn(EndpointId, &str) -> bool + Send + Sync>;

#[derive(Clone, Default)]
pub(crate) struct AccessCheck(Arc<Mutex<Option<AccessCheckFn>>>);

impl AccessCheck {
    fn allows(&self, peer: EndpointId, project_id: &str) -> bool {
        match &*self.0.lock().unwrap() {
            Some(check) => check(peer, project_id),
            None => true,
        }
    }
}

impl fmt::Debug for AccessCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let set = self.0.lock().unwrap().is_some();
        write!(f, "AccessCheck {{ set: {set} }}")
    }
}

// --- share ticket ----------------------------------------------------------

/// A pasteable invite: the host's [`EndpointAddr`] plus the project id.
/// Round-trips through its `Display`/`FromStr` string form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareTicket {
    endpoint: EndpointTicket,
    project_id: String,
}

impl ShareTicket {
    /// Ticket for `project_id` hosted at `addr`. Accepts a full [`EndpointAddr`]
    /// or a bare [`EndpointId`]; the latter needs discovery enabled on both sides.
    pub fn new(addr: impl Into<EndpointAddr>, project_id: impl Into<String>) -> Self {
        Self {
            endpoint: EndpointTicket::new(addr.into()),
            project_id: project_id.into(),
        }
    }

    /// The shared project's id.
    pub fn project_id(&self) -> &str {
        &self.project_id
    }

    /// The hosting device's share identity.
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint.endpoint_addr().id
    }

    // vendor-edit: expose the full dialable address (endpoint_id() drops the
    // direct addrs, which relay-less/bind_local dialing needs).
    /// The hosting device's dialable address.
    pub fn endpoint_addr(&self) -> &EndpointAddr {
        self.endpoint.endpoint_addr()
    }
}

impl Ticket for ShareTicket {
    const KIND: &'static str = "linxivshare";

    fn encode_bytes(&self) -> Vec<u8> {
        postcard::to_stdvec(&(&self.endpoint, &self.project_id))
            .expect("postcard serialization failed")
    }

    fn decode_bytes(bytes: &[u8]) -> Result<Self, ParseError> {
        let (endpoint, project_id) = postcard::from_bytes(bytes)?;
        Ok(Self {
            endpoint,
            project_id,
        })
    }
}

impl fmt::Display for ShareTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode_string())
    }
}

impl FromStr for ShareTicket {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        Self::decode_string(s)
    }
}

// --- custom relay ------------------------------------------------------------

/// A self-hosted relay to dial instead of n0's public ones: url + optional bearer
/// token for `access = shared_token` relays (TODO.md's relay access-control design).
/// n0 discovery stays on — only the relay hop is swapped.
#[derive(Debug, Clone)]
pub struct CustomRelay {
    url: RelayUrl,
    auth_token: Option<String>,
}

impl CustomRelay {
    /// Parses a relay URL (e.g. `https://relay.example.com`) with an optional
    /// bearer auth token.
    pub fn parse(url: &str, auth_token: Option<String>) -> Result<Self> {
        let url = url.parse::<RelayUrl>().context("parsing relay url")?;
        Ok(Self { url, auth_token })
    }

    /// The relay URL (for building a [`crate::NodeAddress`]; never the token).
    pub fn url(&self) -> &RelayUrl {
        &self.url
    }
}

impl presets::Preset for CustomRelay {
    fn apply(self, builder: Builder) -> Builder {
        let mut relay = RelayConfig::new(self.url, None);
        if let Some(token) = self.auth_token {
            relay = relay.with_auth_token(token);
        }
        presets::N0
            .apply(builder)
            .relay_mode(RelayMode::Custom(RelayMap::from(relay)))
    }
}

// --- share node ------------------------------------------------------------

pub(crate) type Projects = Arc<Mutex<HashMap<String, Automerge>>>;

/// A bound p2p node holding the registry of shared project documents.
#[derive(Debug)]
pub struct ShareNode {
    router: Router,
    projects: Projects,
    // vendor-edit: access_check ungated — the linXiv share layer installs a
    // keyhive-free filesystem check.
    access_check: AccessCheck,
    // Whether this node was bound with discovery (N0/custom relay); decides
    // if tickets can drop direct addrs. Stored at bind — not re-derivable
    // from the endpoint later.
    discovery: bool,
    // Remote Query Mode mount point, empty (refuse-all) until the headless
    // bin installs its handler via [`Self::set_api_protocol`].
    api_slot: crate::api::ApiSlot,
    live: LiveProtocol,
}

impl ShareNode {
    /// Binds with n0 discovery + relays: dialable by bare [`EndpointId`].
    pub async fn bind(identity: &DeviceIdentity) -> Result<Self> {
        Self::bind_with(identity, presets::N0, true).await
    }

    /// Binds without discovery or relays: peers must dial the full
    /// [`EndpointAddr`] carried in tickets. Offline/LAN use and tests.
    pub async fn bind_local(identity: &DeviceIdentity) -> Result<Self> {
        Self::bind_with(identity, presets::Minimal, false).await
    }

    /// Binds with n0 discovery, but a self-hosted relay instead of n0's
    /// public ones.
    pub async fn bind_custom_relay(identity: &DeviceIdentity, relay: CustomRelay) -> Result<Self> {
        Self::bind_with(identity, relay, true).await
    }

    async fn bind_with(
        identity: &DeviceIdentity,
        preset: impl presets::Preset,
        discovery: bool,
    ) -> Result<Self> {
        let endpoint = Endpoint::builder(preset)
            .secret_key(identity.secret.clone())
            .bind()
            .await
            .context("binding iroh endpoint")?;
        let (proto, live, projects, access_check) = Self::parts();
        let api_slot = crate::api::ApiSlot::default();
        let router = Router::builder(endpoint)
            .accept(ALPN, proto)
            .accept(LIVE_ALPN, live.clone())
            .accept(crate::api::ALPN, api_slot.clone())
            .spawn();
        Ok(Self::from_parts(
            router,
            projects,
            access_check,
            discovery,
            api_slot,
            live,
        ))
    }

    // vendor-edit: handler/state halves so bind_stack can mount plain sync on
    // a router shared with the beelay + blobs protocols.
    pub(crate) fn parts() -> (SyncProtocol, LiveProtocol, Projects, AccessCheck) {
        let projects = Projects::default();
        let access_check = AccessCheck::default();
        let proto = SyncProtocol {
            projects: projects.clone(),
            access_check: access_check.clone(),
        };
        let live = LiveProtocol {
            projects: projects.clone(),
            access_check: AccessCheck::default(),
            changed: Arc::new(tokio::sync::watch::channel(0).0),
            peers: Arc::default(),
            ephemeral: tokio::sync::broadcast::channel(256).0,
            sessions: Arc::default(),
            open: Arc::default(),
            banned: Arc::default(),
            read_only: Arc::default(),
        };
        (proto, live, projects, access_check)
    }

    pub(crate) fn from_parts(
        router: Router,
        projects: Projects,
        access_check: AccessCheck,
        discovery: bool,
        api_slot: crate::api::ApiSlot,
        live: LiveProtocol,
    ) -> Self {
        Self {
            router,
            projects,
            access_check,
            discovery,
            api_slot,
            live,
        }
    }

    /// This node's share identity.
    pub fn endpoint_id(&self) -> EndpointId {
        self.router.endpoint().id()
    }

    /// The underlying iroh endpoint — for outbound Remote Query dials
    /// ([`crate::api::connect`]); one endpoint serves and dials both ALPNs.
    pub fn endpoint(&self) -> &Endpoint {
        self.router.endpoint()
    }

    /// Installs (or replaces) the access check consulted before serving any project
    /// sync; a denied peer's stream is rejected. Build one from the capability layer
    /// via [`crate::auth::ProjectAuth::access_callback`].
    pub fn set_access_check(&self, check: AccessCheckFn) {
        *self.access_check.0.lock().unwrap() = Some(check);
    }

    /// Like [`Self::set_access_check`], for live sessions. Kept apart because
    /// a live peer writes: admit only documents meant to be edited together.
    pub fn set_live_access_check(&self, check: AccessCheckFn) {
        *self.live.access_check.0.lock().unwrap() = Some(check);
    }

    /// Installs the Remote Query Mode handler served at [`crate::api::ALPN`]. Until
    /// installed, every api connection is refused (the posture desktop nodes keep forever).
    pub fn set_api_protocol(&self, handler: impl Into<Box<dyn DynProtocolHandler>>) {
        self.api_slot.install(handler);
    }

    /// Registers (or replaces) a shared project document.
    pub fn register(&self, project_id: impl Into<String>, doc: Automerge) {
        self.projects.lock().unwrap().insert(project_id.into(), doc);
        self.live.bump();
    }

    /// Drops a registered document; its live sessions end. `false` if unknown.
    pub fn unregister(&self, project_id: &str) -> bool {
        let known = self.projects.lock().unwrap().remove(project_id).is_some();
        self.live.bump();
        known
    }

    /// Runs `f` on the registered document. `None` if the project is unknown.
    /// Wakes live sessions, which ship whatever `f` changed.
    pub fn with_doc<R>(&self, project_id: &str, f: impl FnOnce(&mut Automerge) -> R) -> Option<R> {
        let out = self.projects.lock().unwrap().get_mut(project_id).map(f);
        self.live.bump();
        out
    }

    /// Read-only [`Self::with_doc`]: wakes nobody.
    pub fn read_doc<R>(&self, project_id: &str, f: impl FnOnce(&Automerge) -> R) -> Option<R> {
        self.projects.lock().unwrap().get(project_id).map(f)
    }

    /// Ticks whenever a registered document may have changed (a
    /// [`Self::with_doc`] call or a live peer's edit); says nothing about which.
    pub fn changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.live.changed.subscribe()
    }

    /// Sends an ephemeral message to every live peer of a project. Dropped,
    /// not queued, when nobody is connected or it exceeds 64 KiB.
    pub fn live_send(&self, project_id: &str, bytes: Vec<u8>) {
        if bytes.len() <= MAX_EPHEMERAL {
            let _ = self.live.ephemeral.send(LiveMessage {
                project_id: project_id.to_string(),
                bytes: bytes.into(),
                origin: 0,
            });
        }
    }

    /// Every ephemeral message crossing this node, own ones included (see
    /// [`LiveMessage::is_remote`]). A slow reader skips messages, not blocks.
    pub fn live_messages(&self) -> tokio::sync::broadcast::Receiver<LiveMessage> {
        self.live.ephemeral.subscribe()
    }

    /// Gives a registered project a second, read-only name. A peer that
    /// dials `alias` follows the project live, and anything it tries to
    /// write is discarded here. The alias is a separate capability: knowing
    /// it reveals nothing about the project's own id.
    pub fn live_read_only_alias(&self, alias: impl Into<String>, project_id: impl Into<String>) {
        self.live
            .read_only
            .lock()
            .unwrap()
            .insert(alias.into(), project_id.into());
    }

    /// Withdraws a read-only name; sessions already open on it run on.
    pub fn live_drop_alias(&self, alias: &str) {
        self.live.read_only.lock().unwrap().remove(alias);
    }

    /// A pasteable invite to follow a project through its read-only `alias`.
    pub fn live_alias_ticket(&self, alias: &str) -> Result<ShareTicket> {
        if !self.live.read_only.lock().unwrap().contains_key(alias) {
            return Err(anyerr!("no read-only alias {alias}"));
        }
        let mut addr = self.router.endpoint().addr();
        if self.discovery {
            addr = relay_only(addr);
        }
        Ok(ShareTicket::new(addr, alias))
    }

    /// The open live sessions on a project.
    pub fn live_sessions(&self, project_id: &str) -> Vec<LiveSession> {
        self.live
            .open
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, s)| s.project == project_id)
            .map(|(id, s)| LiveSession {
                id: *id,
                since: s.since,
                inbound: s.inbound,
            })
            .collect()
    }

    /// Ends one inbound session and turns its endpoint away for a minute.
    /// The peer sees a deliberate close ([`JoinError::Kicked`]), not a
    /// dropped connection. `false` if the session is already gone.
    pub fn live_kick(&self, session: u64) -> bool {
        match self.live.open.lock().unwrap().get(&session) {
            Some(entry) if entry.inbound => {
                entry.kick.notify_one();
                true
            }
            _ => false,
        }
    }

    /// Open live sessions on a project, inbound and outbound.
    pub fn live_peers(&self, project_id: &str) -> usize {
        self.live
            .peers
            .lock()
            .unwrap()
            .get(project_id)
            .copied()
            .unwrap_or(0)
    }

    /// Dials the ticket's host and holds a live session open: edits flow both
    /// ways as they land. Returns only when the session ends (`Err`, always);
    /// drop the future to hang up, call again to reconnect.
    pub async fn live(&self, ticket: &ShareTicket) -> Result<(), JoinError> {
        self.projects
            .lock()
            .unwrap()
            .entry(ticket.project_id.clone())
            .or_default();
        let conn = self
            .router
            .endpoint()
            .connect(ticket.endpoint.endpoint_addr().clone(), LIVE_ALPN)
            .await
            .context("dialing live host")?;
        let session = async {
            let (mut send, mut recv) = conn.open_bi().await.std_context("opening live stream")?;
            send_frame(&mut send, ticket.project_id.as_bytes()).await?;
            self.live
                .session(&ticket.project_id, &mut send, &mut recv, false, false)
                .await
                .0
        };
        let res = session.await;
        match (res, conn.close_reason()) {
            (Ok(()), _) => Ok(()),
            (Err(_), Some(iroh::endpoint::ConnectionError::ApplicationClosed(c)))
                if c.error_code == REFUSED_CODE.into() =>
            {
                Err(JoinError::Refused)
            }
            (Err(_), Some(iroh::endpoint::ConnectionError::ApplicationClosed(c)))
                if c.error_code == KICKED_CODE.into() =>
            {
                Err(JoinError::Kicked)
            }
            (Err(e), _) => Err(JoinError::Other(e)),
        }
    }

    /// A snapshot (fork) of the registered document. `None` if unknown.
    pub fn doc(&self, project_id: &str) -> Option<Automerge> {
        self.projects
            .lock()
            .unwrap()
            .get(project_id)
            .map(|d| d.fork())
    }

    /// A pasteable invite for a registered project. On a discovery-bound node,
    /// direct addrs are dropped once a relay is known — shipping LAN/VPN addrs
    /// leaks them. Offline-LAN joins should use [`Self::bind_local`], whose tickets
    /// keep the full addr; with no relay known yet the full addr is kept, since a
    /// ticket must always carry at least one transport addr.
    // ponytail: no always-short/always-full knob; add one if the relay-only
    // heuristic bites real users.
    pub fn ticket(&self, project_id: &str) -> Result<ShareTicket> {
        if !self.projects.lock().unwrap().contains_key(project_id) {
            return Err(anyerr!("project {project_id} is not registered"));
        }
        let mut addr = self.router.endpoint().addr();
        if self.discovery {
            addr = relay_only(addr);
        }
        Ok(ShareTicket::new(addr, project_id))
    }

    /// Joins (or re-syncs) a shared project: dials the ticket's host and runs one
    /// sync session, starting from an empty document when the project is new here.
    pub async fn join(&self, ticket: &ShareTicket) -> Result<(), JoinError> {
        self.projects
            .lock()
            .unwrap()
            .entry(ticket.project_id.clone())
            .or_default();
        let conn = self
            .router
            .endpoint()
            .connect(ticket.endpoint.endpoint_addr().clone(), ALPN)
            .await
            .context("dialing share host")?;
        let session = async {
            let (mut send, mut recv) = conn.open_bi().await.std_context("opening sync stream")?;
            send_frame(&mut send, ticket.project_id.as_bytes()).await?;
            run_sync(
                &self.projects,
                &ticket.project_id,
                &mut send,
                &mut recv,
                true,
            )
            .await
        };
        match session.await {
            Ok(()) => {
                // we received the last sync message, so we close; the responder awaits it.
                conn.close(0u32.into(), b"done");
                Ok(())
            }
            // vendor-edit: a REFUSED_CODE close from the host means the project is
            // unknown/denied there; surface it typed instead of as a stream error.
            Err(e) => match conn.close_reason() {
                Some(iroh::endpoint::ConnectionError::ApplicationClosed(c))
                    if c.error_code == REFUSED_CODE.into() =>
                {
                    Err(JoinError::Refused)
                }
                _ => Err(JoinError::Other(e)),
            },
        }
    }

    /// Graceful shutdown: stops accepting and closes the endpoint (flushing
    /// in-flight data).
    pub async fn shutdown(&self) -> Result<()> {
        self.router.shutdown().await.std_context("router shutdown")
    }
}

// vendor-edit: typed join failure so callers can map a host refusal
// (unknown/denied project) to "not found" instead of a transport fault.
#[derive(Debug)]
pub enum JoinError {
    /// The host answered but refuses to serve this project.
    Refused,
    /// The host ended a live session on purpose, or is turning this device
    /// away after doing so. Dialing straight back will get the same.
    Kicked,
    Other(AnyError),
}

impl fmt::Display for JoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JoinError::Refused => write!(f, "host refused: share unknown or access denied"),
            JoinError::Kicked => write!(f, "host removed this device from the session"),
            JoinError::Other(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for JoinError {}

impl From<AnyError> for JoinError {
    fn from(e: AnyError) -> Self {
        JoinError::Other(e)
    }
}

// --- protocol handler ------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) struct SyncProtocol {
    projects: Projects,
    access_check: AccessCheck,
}

impl ProtocolHandler for SyncProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        // only resolves once the initiator has written the project-id frame.
        let (mut send, mut recv) = conn.accept_bi().await?;
        let project_id = recv_frame(&mut recv)
            .await?
            .ok_or_else(|| anyerr!("initiator sent empty project id"))?;
        let project_id = String::from_utf8(project_id).map_err(AcceptError::from_err)?;
        // vendor-edit: unknown/denied projects close with REFUSED_CODE so the
        // joining side sees a detectable refusal, not a generic handler error.
        if !self.access_check.allows(conn.remote_id(), &project_id)
            || !self.projects.lock().unwrap().contains_key(&project_id)
        {
            conn.close(REFUSED_CODE.into(), b"refused");
            return Ok(());
        }
        run_sync(&self.projects, &project_id, &mut send, &mut recv, false).await?;
        // we sent the last sync message: wait for the initiator to close so the
        // tail data isn't dropped.
        conn.closed().await;
        Ok(())
    }
}

// --- live sessions ---------------------------------------------------------

/// Serves [`LIVE_ALPN`]: shares the sync registry, with its own access check
/// and the change tick that wakes every open session.
#[derive(Debug, Clone)]
pub(crate) struct LiveProtocol {
    projects: Projects,
    access_check: AccessCheck,
    changed: Arc<tokio::sync::watch::Sender<u64>>,
    peers: Arc<Mutex<HashMap<String, usize>>>,
    ephemeral: tokio::sync::broadcast::Sender<LiveMessage>,
    // Source of session ids, so a relayed message skips the session it came in on.
    sessions: Arc<std::sync::atomic::AtomicU64>,
    // Every open session, so one can be listed and ended.
    open: Arc<Mutex<HashMap<u64, SessionEntry>>>,
    // Endpoints kicked from a project, and when.
    banned: Arc<Mutex<HashMap<(String, EndpointId), std::time::Instant>>>,
    // Read-only names for projects: alias -> project.
    read_only: Arc<Mutex<HashMap<String, String>>>,
}

impl ProtocolHandler for LiveProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let project_id = recv_frame(&mut recv)
            .await?
            .ok_or_else(|| anyerr!("initiator sent empty project id"))?;
        let asked = String::from_utf8(project_id).map_err(AcceptError::from_err)?;
        // The peer may have dialed a read-only name for the project.
        let alias = self.read_only.lock().unwrap().get(&asked).cloned();
        let (project_id, read_only) = match alias {
            Some(project) => (project, true),
            None => (asked.clone(), false),
        };
        // The access check judges the name that was asked for.
        if !self.access_check.allows(conn.remote_id(), &asked)
            || !self.projects.lock().unwrap().contains_key(&project_id)
        {
            conn.close(REFUSED_CODE.into(), b"refused");
            return Ok(());
        }
        let ban = (project_id.clone(), conn.remote_id());
        {
            let mut banned = self.banned.lock().unwrap();
            banned.retain(|_, at| at.elapsed() < KICK_BAN);
            if banned.contains_key(&ban) {
                conn.close(KICKED_CODE.into(), b"kicked");
                return Ok(());
            }
        }
        // An ended session is routine (peer left, doc unregistered), not a
        // handler fault.
        let (_, kicked) = self
            .session(&project_id, &mut send, &mut recv, true, read_only)
            .await;
        if kicked {
            self.banned
                .lock()
                .unwrap()
                .insert(ban, std::time::Instant::now());
            conn.close(KICKED_CODE.into(), b"kicked");
            // Let the close reach the peer before the connection is dropped.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), conn.closed()).await;
        } else {
            conn.close(0u32.into(), b"live over");
        }
        Ok(())
    }
}

impl LiveProtocol {
    fn bump(&self) {
        self.changed.send_modify(|n| *n = n.wrapping_add(1));
    }

    /// One live session, symmetric for both ends: a writer that ships sync
    /// messages on every change tick and a reader that applies the peer's.
    /// Runs until the stream breaks or the project is unregistered.
    // ponytail: every admitted peer may write; role-gate here (viewers get the
    // reader half dropped) when live docs go behind keyhive.
    /// The flag is true when the session ended because it was kicked.
    async fn session(
        &self,
        project_id: &str,
        send: &mut SendStream,
        recv: &mut RecvStream,
        inbound: bool,
        read_only: bool,
    ) -> (Result<()>, bool) {
        struct Peer<'a>(&'a LiveProtocol, &'a str, u64);
        impl Drop for Peer<'_> {
            fn drop(&mut self) {
                self.0.open.lock().unwrap().remove(&self.2);
                let mut peers = self.0.peers.lock().unwrap();
                if let Some(n) = peers.get_mut(self.1) {
                    *n -= 1;
                    if *n == 0 {
                        peers.remove(self.1);
                    }
                }
                drop(peers);
                self.0.bump();
            }
        }
        *self
            .peers
            .lock()
            .unwrap()
            .entry(project_id.to_string())
            .or_default() += 1;
        let me = 1 + self
            .sessions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let kick = Arc::new(tokio::sync::Notify::new());
        self.open.lock().unwrap().insert(
            me,
            SessionEntry {
                project: project_id.to_string(),
                since: std::time::Instant::now(),
                inbound,
                kick: kick.clone(),
            },
        );
        let _peer = Peer(self, project_id, me);
        self.bump();
        let mut ephemeral = self.ephemeral.subscribe();

        // Lock order: projects, then state. Neither is held across an await.
        let state = Mutex::new(sync::State::new());
        let gone = || anyerr!("project {project_id} is not registered");
        let mut ticks = self.changed.subscribe();
        let writer = async {
            loop {
                // Mark the tick seen first: a change landing mid-drain re-wakes us.
                ticks.borrow_and_update();
                loop {
                    let msg = {
                        let projects = self.projects.lock().unwrap();
                        let doc = projects.get(project_id).ok_or_else(gone)?;
                        doc.generate_sync_message(&mut state.lock().unwrap())
                    };
                    match msg {
                        Some(msg) => send_tagged(send, LIVE_SYNC, &msg.encode()).await?,
                        None => break,
                    }
                }
                tokio::select! {
                    tick = ticks.changed() => {
                        tick.map_err(|_| anyerr!("node shut down"))?;
                    }
                    // Relay: everything on this project except what this
                    // session itself brought in.
                    msg = ephemeral.recv() => match msg {
                        Ok(m) if m.project_id == project_id && m.origin != me => {
                            send_tagged(send, LIVE_EPHEMERAL, &m.bytes).await?;
                        }
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(_) => return Err(anyerr!("node shut down")),
                    },
                    _ = tokio::time::sleep(LIVE_KEEPALIVE) => send_frame(send, &[]).await?,
                }
            }
        };
        let reader = async {
            loop {
                // An empty frame is a keepalive.
                let Some(buf) = recv_frame(recv).await? else {
                    continue;
                };
                let (tag, body) = (buf[0], &buf[1..]);
                if tag == LIVE_EPHEMERAL {
                    if body.len() <= MAX_EPHEMERAL {
                        let _ = self.ephemeral.send(LiveMessage {
                            project_id: project_id.to_string(),
                            bytes: body.into(),
                            origin: me,
                        });
                    }
                    continue;
                }
                if tag != LIVE_SYNC {
                    return Err(anyerr!("unknown live frame tag {tag}"));
                }
                let mut msg = sync::Message::decode(body).std_context("decoding sync message")?;
                {
                    use automerge::ReadDoc as _;
                    let mut projects = self.projects.lock().unwrap();
                    let doc = projects.get_mut(project_id).ok_or_else(gone)?;
                    if read_only {
                        // The peer may say what it has, not change the doc.
                        msg.changes = Vec::<Vec<u8>>::new().into();
                        // Heads we lack are its own edits, which we will
                        // never take; left in, sync could never settle.
                        if msg
                            .heads
                            .iter()
                            .any(|h| doc.get_change_by_hash(h).is_none())
                        {
                            msg.heads = doc.get_heads();
                        }
                    }
                    doc.receive_sync_message(&mut state.lock().unwrap(), msg)
                        .std_context("applying sync message")?;
                }
                self.bump();
            }
        };
        tokio::select! {
            r = writer => (r, false),
            r = reader => (r, false),
            _ = kick.notified() => (Err(anyerr!("session kicked")), true),
        }
    }
}

async fn send_tagged(send: &mut SendStream, tag: u8, body: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(1 + body.len());
    frame.push(tag);
    frame.extend_from_slice(body);
    send_frame(send, &frame).await
}

// --- lockstep automerge sync -----------------------------------------------

/// One lockstep sync session over an open bidi stream: each round both sides send
/// and receive one optional message; done when both send `None`. `initiate` picks send-first.
async fn run_sync(
    projects: &Projects,
    project_id: &str,
    send: &mut SendStream,
    recv: &mut RecvStream,
    initiate: bool,
) -> Result<()> {
    // ponytail: sync a fork taken at session start so the registry lock is never
    // held across an await; local edits made mid-session ship on the next sync.
    let mut fork = projects
        .lock()
        .unwrap()
        .get(project_id)
        .ok_or_else(|| anyerr!("project {project_id} is not registered"))?
        .fork();
    let mut state = sync::State::new();
    let apply = |fork: &mut Automerge, state: &mut sync::State, msg: sync::Message| {
        fork.receive_sync_message(state, msg)
            .std_context("applying sync message")?;
        let mut projects = projects.lock().unwrap();
        let shared = projects
            .get_mut(project_id)
            .ok_or_else(|| anyerr!("project {project_id} vanished mid-sync"))?;
        shared.merge(fork).std_context("merging synced changes")?;
        Ok::<_, AnyError>(())
    };
    if initiate {
        for _ in 0..MAX_SYNC_ROUNDS {
            let our = fork.generate_sync_message(&mut state);
            let local_done = our.is_none();
            send_msg(our, send).await?;
            let their = recv_msg(recv).await?;
            let remote_done = their.is_none();
            if let Some(msg) = their {
                apply(&mut fork, &mut state, msg)?;
            }
            if local_done && remote_done {
                return Ok(());
            }
        }
    } else {
        for _ in 0..MAX_SYNC_ROUNDS {
            let their = recv_msg(recv).await?;
            let remote_done = their.is_none();
            if let Some(msg) = their {
                apply(&mut fork, &mut state, msg)?;
            }
            let our = fork.generate_sync_message(&mut state);
            let local_done = our.is_none();
            send_msg(our, send).await?;
            if local_done && remote_done {
                return Ok(());
            }
        }
    }
    // a peer can keep a session "alive" forever with non-converging traffic,
    // which no read timeout catches — cap the rounds instead.
    Err(anyerr!(
        "sync did not converge within {MAX_SYNC_ROUNDS} rounds"
    ))
}

// --- framing: 8-byte LE length prefix, 0 = "no message this round" ----------

async fn send_msg(msg: Option<sync::Message>, send: &mut SendStream) -> Result<()> {
    match msg {
        // an encoded sync message is never empty, so it can't alias the
        // zero-length "done" frame.
        Some(msg) => send_frame(send, &msg.encode()).await,
        None => send_frame(send, &[]).await,
    }
}

async fn recv_msg(recv: &mut RecvStream) -> Result<Option<sync::Message>> {
    match recv_frame(recv).await? {
        Some(buf) => Ok(Some(
            sync::Message::decode(&buf).std_context("decoding sync message")?,
        )),
        None => Ok(None),
    }
}

pub(crate) async fn send_frame(send: &mut SendStream, bytes: &[u8]) -> Result<()> {
    send.write_all(&(bytes.len() as u64).to_le_bytes())
        .await
        .std_context("writing frame")?;
    send.write_all(bytes).await.std_context("writing frame")?;
    Ok(())
}

/// `None` for a zero-length frame. The whole frame must arrive within [`RECV_TIMEOUT`]
/// — every protocol read in this crate routes through here, the single deadline for all.
pub(crate) async fn recv_frame(recv: &mut RecvStream) -> Result<Option<Vec<u8>>> {
    recv_frame_max(recv, MAX_FRAME).await
}

/// Like [`recv_frame`], but rejects a declared length above `max_len`
/// before allocating the buffer.
pub(crate) async fn recv_frame_max(recv: &mut RecvStream, max_len: u64) -> Result<Option<Vec<u8>>> {
    tokio::time::timeout(RECV_TIMEOUT, async {
        let mut len = [0u8; 8];
        recv.read_exact(&mut len)
            .await
            .std_context("reading frame length")?;
        let len = u64::from_le_bytes(len);
        if len == 0 {
            return Ok(None);
        }
        if len > max_len {
            return Err(anyerr!("peer sent oversized frame ({len} bytes)"));
        }
        let mut buf = vec![0u8; len as usize];
        recv.read_exact(&mut buf)
            .await
            .std_context("reading frame body")?;
        Ok(Some(buf))
    })
    .await
    .map_err(|_| anyerr!("timed out waiting for peer frame"))?
}

/// Keeps only the relay entries of `addr`; if that would leave zero transport addrs
/// (no relay known yet), keeps the full addr so the ticket stays dialable.
fn relay_only(mut addr: EndpointAddr) -> EndpointAddr {
    if addr.addrs.iter().any(TransportAddr::is_relay) {
        addr.addrs.retain(TransportAddr::is_relay);
    }
    addr
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_only_keeps_exactly_the_relay_entries() {
        let id = SecretKey::generate().public();
        let relay: RelayUrl = "https://relay.example".parse().unwrap();
        let addr = EndpointAddr::new(id)
            .with_relay_url(relay.clone())
            .with_ip_addr("192.168.1.2:4433".parse().unwrap())
            .with_ip_addr("10.0.0.7:4433".parse().unwrap());
        let short = relay_only(addr);
        assert_eq!(
            short.addrs.into_iter().collect::<Vec<_>>(),
            vec![TransportAddr::Relay(relay)]
        );
    }

    #[test]
    fn relay_only_keeps_full_addr_when_no_relay_known() {
        let id = SecretKey::generate().public();
        let addr = EndpointAddr::new(id).with_ip_addr("192.168.1.2:4433".parse().unwrap());
        let out = relay_only(addr.clone());
        assert!(!out.is_empty(), "a ticket must carry >0 transport addrs");
        assert_eq!(out, addr);
    }
}
