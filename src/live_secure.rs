//! End-to-end encrypted live documents: automerge sync between members, with
//! every message sealed by [`crate::live_seal`] and carried on a live
//! session's ephemeral lane.
//!
//! The lane is a broadcast that the host relays without reading, so the host
//! needs no key and need not be a member. An edit goes out once, as its raw
//! changes, to everyone. Automerge sync between two members is kept for
//! what a broadcast cannot do: catching a member up when it says hello, and
//! repairing a gap when a broadcast was missed. Edits from a member without
//! the Edit role are discarded on receipt.
//!
//! [`SecureLive`] does no I/O. Feed it frames from the lane and send what it
//! hands back.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use automerge::{
    Automerge, ReadDoc as _,
    sync::{self, SyncDoc},
};
use n0_error::{Result, StdResultExt, anyerr};
use rand::Rng as _;
use serde::{Deserialize, Serialize};

use crate::auth::{AuthIdentity, MemberId, ProjectAuth, Role};
use crate::live_seal::{LiveSealer, Opened, Payload, Rejected};

/// Payloads above this are split, leaving room for the seal inside one
/// ephemeral message.
const PART: usize = crate::sync::MAX_EPHEMERAL / 2;
/// Largest reassembled payload accepted.
const MAX_PAYLOAD: usize = 64 * 1024 * 1024;
/// A peer not heard from for this long is dropped; hellos (every 20s) keep
/// it alive, so this allows one to go missing.
const PEER_TTL: Duration = Duration::from_secs(50);

type Session = [u8; 8];

#[derive(Serialize, Deserialize)]
enum Wire {
    /// "I am here." `session` changes when the sender restarts, which tells
    /// peers to forget what they believed it had.
    Hello { session: Session },
    /// One automerge sync message, for `to` alone: catch-up and repair.
    Sync { to: [u8; 32], msg: Vec<u8> },
    /// An edit, as the automerge changes it made, for everyone at once.
    Changes(Vec<Vec<u8>>),
    /// Not part of the document: presence, cursors.
    Ephemeral(Vec<u8>),
    /// A slice of a payload too big for one message.
    Part {
        id: Session,
        index: u32,
        total: u32,
        bytes: Vec<u8>,
    },
}

/// Something the application should react to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The document gained changes from a peer.
    Changed,
    /// A peer's ephemeral payload, with who verifiably sent it.
    Ephemeral { sender: MemberId, bytes: Vec<u8> },
}

/// The result of feeding one frame in.
#[derive(Debug, Default)]
pub struct Output {
    /// Frames to send on the lane, in order.
    pub frames: Vec<Vec<u8>>,
    pub events: Vec<Event>,
    /// Set when the frame yielded a payload: its sender is, right now, a
    /// member, and whoever delivered the frame spoke for it. A host uses
    /// this as proof that a session belongs to a member.
    pub verified: Option<MemberId>,
    /// Set when the frame was dropped, with why. `NotMember` means a validly
    /// signed frame from someone with no role: an outsider or a revoked member.
    pub rejected: Option<Rejected>,
}

struct Peer {
    session: Session,
    state: sync::State,
    heard: Instant,
}

/// A partly received split payload.
struct Assembly {
    id: Session,
    parts: Vec<Option<Vec<u8>>>,
    size: usize,
}

/// One device's end of an encrypted live document.
// Lock order: doc, then peers, then outgoing or mine (`assembling` is never
// nested). Never hold one across an await.
pub struct SecureLive {
    sealer: LiveSealer,
    project: String,
    me: MemberId,
    session: Session,
    doc: Mutex<Automerge>,
    /// Changes made by [`Self::edit`] and not yet broadcast.
    outgoing: Mutex<Vec<Vec<u8>>>,
    peers: Mutex<HashMap<[u8; 32], Peer>>,
    /// One split payload in flight per sender.
    assembling: Mutex<HashMap<[u8; 32], Assembly>>,
    /// The automerge actors [`Self::edit`] has written as: ours, as against
    /// a peer's. Several, because a merged-in fork writes as its own.
    // ponytail: in memory only. Edits typed before a restart are not known
    // as ours afterwards; keep the actors with the saved doc if that bites.
    mine: Mutex<HashSet<automerge::ActorId>>,
}

impl std::fmt::Debug for SecureLive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecureLive({:?})", self.sealer)
    }
}

impl SecureLive {
    /// `project` is the keyhive project whose members share the document;
    /// `channel` names this document within it.
    pub fn new(identity: &AuthIdentity, project: &str, channel: &str, doc: Automerge) -> Self {
        Self {
            sealer: LiveSealer::new(identity, project, channel),
            project: project.to_string(),
            me: identity.member_id(),
            session: rand::thread_rng().r#gen(),
            doc: Mutex::new(doc),
            outgoing: Mutex::default(),
            peers: Mutex::default(),
            assembling: Mutex::default(),
            mine: Mutex::default(),
        }
    }

    /// The keyhive project whose members can read this document.
    pub fn project(&self) -> &str {
        &self.project
    }

    /// Reads the document.
    pub fn read<R>(&self, f: impl FnOnce(&Automerge) -> R) -> R {
        f(&self.doc.lock().unwrap())
    }

    /// Changes the document. Follow with [`Self::flush`] to tell peers.
    pub fn edit<R>(&self, f: impl FnOnce(&mut Automerge) -> R) -> R {
        let mut doc = self.doc.lock().unwrap();
        let before = doc.get_heads();
        let out = f(&mut doc);
        // Exactly what `f` added: nothing from a peer can land mid-call.
        let made = doc.get_changes(&before);
        self.mine
            .lock()
            .unwrap()
            .extend(made.iter().map(|c| c.actor_id().clone()));
        self.outgoing
            .lock()
            .unwrap()
            .extend(made.iter().map(|c| c.raw_bytes().to_vec()));
        out
    }

    /// Members currently in the conversation.
    pub fn peers(&self) -> Vec<MemberId> {
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|_, p| p.heard.elapsed() < PEER_TTL);
        peers.keys().map(|id| MemberId(*id)).collect()
    }

    /// Drops a member from the conversation at once (its session ended, or
    /// it was removed) without waiting for it to time out. It is welcome
    /// back with a hello.
    pub fn forget(&self, member: MemberId) {
        self.peers.lock().unwrap().remove(&member.0);
        self.assembling.lock().unwrap().remove(&member.0);
    }

    /// This device's own role on the project, if it has one.
    pub async fn role(&self, auth: &ProjectAuth) -> Option<Role> {
        auth.query_access(&self.project, self.me).await.ok()?
    }

    /// Seals one payload, splitting it when it is too big for one message.
    async fn seal(&self, auth: &ProjectAuth, wire: &Wire, out: &mut Vec<Vec<u8>>) -> Result<()> {
        let plain = postcard::to_stdvec(wire).std_context("encoding live payload")?;
        let parts: Vec<Vec<u8>> = if plain.len() <= PART {
            vec![plain]
        } else {
            let id: Session = rand::thread_rng().r#gen();
            let total = plain.len().div_ceil(PART) as u32;
            plain
                .chunks(PART)
                .enumerate()
                .map(|(index, bytes)| {
                    postcard::to_stdvec(&Wire::Part {
                        id,
                        index: index as u32,
                        total,
                        bytes: bytes.to_vec(),
                    })
                    .expect("part encodes")
                })
                .collect()
        };
        for part in parts {
            let sealed = self.sealer.seal(auth, &part).await?;
            out.extend(sealed.key_frame);
            out.push(sealed.frame);
        }
        Ok(())
    }

    /// Announces this device: its sender key, then a hello. Send when joining
    /// and every so often after (it also un-sticks a lost sync message).
    pub async fn hello(&self, auth: &ProjectAuth) -> Result<Vec<Vec<u8>>> {
        let mut out = vec![self.sealer.key_frame(auth).await?];
        let hello = Wire::Hello {
            session: self.session,
        };
        self.seal(auth, &hello, &mut out).await?;
        Ok(out)
    }

    /// Seals an ephemeral payload for every member.
    pub async fn ephemeral(&self, auth: &ProjectAuth, bytes: Vec<u8>) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        self.seal(auth, &Wire::Ephemeral(bytes), &mut out).await?;
        Ok(out)
    }

    /// The sync messages owed to peers right now. `only` narrows it to one.
    fn owed(&self, only: Option<[u8; 32]>) -> Vec<Wire> {
        let doc = self.doc.lock().unwrap();
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|_, p| p.heard.elapsed() < PEER_TTL);
        peers
            .iter_mut()
            .filter(|(id, _)| only.is_none_or(|only| only == **id))
            .filter_map(|(id, peer)| {
                let msg = doc.generate_sync_message(&mut peer.state)?;
                Some(Wire::Sync {
                    to: *id,
                    msg: msg.encode(),
                })
            })
            .collect()
    }

    /// Frames telling peers about local changes: one broadcast, however
    /// many members there are. Call after [`Self::edit`].
    pub async fn flush(&self, auth: &ProjectAuth) -> Result<Vec<Vec<u8>>> {
        let changes = std::mem::take(&mut *self.outgoing.lock().unwrap());
        let mut out = Vec::new();
        if !changes.is_empty() {
            self.seal(auth, &Wire::Changes(changes), &mut out).await?;
        }
        Ok(out)
    }

    /// Does the document hold edits of our own that the holder of `heads`
    /// lacks, and nothing else it lacks? Never true for empty or unknown
    /// heads: those say nothing about what was turned down.
    fn only_ours_beyond(&self, doc: &Automerge, heads: &[automerge::ChangeHash]) -> bool {
        if heads.is_empty() || heads.iter().any(|h| doc.get_change_by_hash(h).is_none()) {
            return false;
        }
        let beyond = doc.get_changes(heads);
        let mine = self.mine.lock().unwrap();
        !beyond.is_empty() && beyond.iter().all(|c| mine.contains(c.actor_id()))
    }

    /// Did this device, no editor now, type what an editor at `heads` lacks?
    /// Nobody will take that. The document is unlocked for the role lookup:
    /// check [`Self::only_ours_beyond`] again under the lock.
    async fn typed_as_reader(&self, auth: &ProjectAuth, heads: &[automerge::ChangeHash]) -> bool {
        let unshared = self.only_ours_beyond(&self.doc.lock().unwrap(), heads);
        unshared && self.role(auth).await.is_some_and(|role| role < Role::Edit)
    }

    /// Rewinds the document to `heads`, forgetting everything built on what
    /// it held beyond them.
    fn rewind(
        &self,
        doc: &mut Automerge,
        peers: &mut HashMap<[u8; 32], Peer>,
        heads: &[automerge::ChangeHash],
    ) -> Result<()> {
        *doc = doc.fork_at(heads).std_context("dropping own edits")?;
        self.outgoing.lock().unwrap().clear();
        // What peers were believed to have no longer holds.
        for peer in peers.values_mut() {
            peer.state = sync::State::new();
        }
        Ok(())
    }

    /// Starts a fresh sync round with one peer: forgets what we believed it
    /// had, so the opening message is a summary and not a resend.
    fn resync(&self, peer: [u8; 32]) -> Vec<Wire> {
        if let Some(peer) = self.peers.lock().unwrap().get_mut(&peer) {
            peer.state = sync::State::new();
        }
        self.owed(Some(peer))
    }

    /// Takes one frame from the lane.
    pub async fn receive(&self, auth: &ProjectAuth, frame: &[u8]) -> Output {
        let mut out = Output::default();
        let payloads = match self.sealer.open(auth, frame).await {
            Opened::Payloads(payloads) => payloads,
            Opened::NeedKey(ask) => {
                out.frames.push(ask);
                return out;
            }
            Opened::KeyWanted(answer) => {
                out.frames.extend(answer);
                return out;
            }
            Opened::NotForUs => return out,
            Opened::Rejected(why) => {
                out.rejected = Some(why);
                return out;
            }
        };
        out.verified = payloads.first().map(|p| p.sender);
        for payload in payloads {
            // A send failure here is a keyhive failure; the next hello retries.
            let _ = self.handle(auth, payload, &mut out).await;
        }
        out
    }

    async fn handle(&self, auth: &ProjectAuth, payload: Payload, out: &mut Output) -> Result<()> {
        let sender = payload.sender.0;
        if sender == self.me.0 {
            return Ok(());
        }
        let wire: Wire = postcard::from_bytes(&payload.bytes).std_context("live payload")?;
        let reply = match wire {
            Wire::Part {
                id,
                index,
                total,
                bytes,
            } => {
                let Some(whole) = self.assemble(sender, id, index, total, bytes) else {
                    return Ok(());
                };
                // Parts carry anything but parts.
                let inner = Payload {
                    bytes: whole,
                    ..payload
                };
                if matches!(
                    postcard::from_bytes::<Wire>(&inner.bytes),
                    Ok(Wire::Part { .. }) | Err(_)
                ) {
                    return Err(anyerr!("malformed split payload"));
                }
                return Box::pin(self.handle(auth, inner, out)).await;
            }
            Wire::Ephemeral(bytes) => {
                out.events.push(Event::Ephemeral {
                    sender: payload.sender,
                    bytes,
                });
                return Ok(());
            }
            Wire::Hello { session } => {
                let unknown = {
                    let mut peers = self.peers.lock().unwrap();
                    let known = peers.get_mut(&sender).filter(|p| p.session == session);
                    match known {
                        Some(peer) => {
                            peer.heard = Instant::now();
                            false
                        }
                        None => {
                            peers.insert(
                                sender,
                                Peer {
                                    session,
                                    state: sync::State::new(),
                                    heard: Instant::now(),
                                },
                            );
                            true
                        }
                    }
                };
                if unknown {
                    // Introduce ourselves back, once, so it syncs with us too.
                    out.frames.extend(self.hello(auth).await?);
                }
                // Every hello is a chance to level up: a newcomer catches up,
                // and a periodic one mends anything a broadcast lost.
                self.resync(sender)
            }
            Wire::Changes(changes) => {
                if payload.role < Role::Edit {
                    return Ok(());
                }
                let (changed, gap) = {
                    let mut doc = self.doc.lock().unwrap();
                    let before = doc.get_heads();
                    let changes = changes
                        .iter()
                        .map(|bytes| automerge::Change::try_from(bytes.as_slice()))
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .std_context("decoding broadcast change")?;
                    // Out of order is fine: automerge holds a change until
                    // what it builds on arrives.
                    doc.apply_changes(changes)
                        .std_context("applying broadcast change")?;
                    (
                        doc.get_heads() != before,
                        !doc.get_missing_deps(&[]).is_empty(),
                    )
                };
                if let Some(peer) = self.peers.lock().unwrap().get_mut(&sender) {
                    peer.heard = Instant::now();
                }
                if changed {
                    out.events.push(Event::Changed);
                }
                if gap {
                    // We missed something this builds on: ask its sender.
                    self.resync(sender)
                } else {
                    Vec::new()
                }
            }
            Wire::Sync { to, msg } => {
                if to != self.me.0 {
                    return Ok(());
                }
                let mut msg = sync::Message::decode(&msg).std_context("decoding sync message")?;
                let reader = payload.role < Role::Edit;
                if reader {
                    // A reader may tell us what it has, not change the document.
                    msg.changes = Vec::<Vec<u8>>::new().into();
                }
                let turned_down = !reader && self.typed_as_reader(auth, &msg.heads).await;
                let changed = {
                    let mut doc = self.doc.lock().unwrap();
                    if reader
                        && msg
                            .heads
                            .iter()
                            .any(|h| doc.get_change_by_hash(h).is_none())
                    {
                        // Heads we lack are edits of its own, which we will
                        // never take. Left in, the two sides could never
                        // agree and would trade messages forever; so for
                        // "are we done" the reader counts as level with us.
                        // What it is missing is still found from its `have`
                        // and `need`, which are untouched.
                        msg.heads = doc.get_heads();
                    }
                    let mut peers = self.peers.lock().unwrap();
                    // Checked again: the document was unlocked meanwhile.
                    let dropped = turned_down
                        && peers.contains_key(&sender)
                        && self.only_ours_beyond(&doc, &msg.heads);
                    if dropped {
                        self.rewind(&mut doc, &mut peers, &msg.heads)?;
                    }
                    let Some(peer) = peers.get_mut(&sender) else {
                        // No hello yet: it will come, and sync restarts then.
                        return Ok(());
                    };
                    peer.heard = Instant::now();
                    let before = doc.get_heads();
                    doc.receive_sync_message(&mut peer.state, msg)
                        .std_context("applying sync message")?;
                    dropped || doc.get_heads() != before
                };
                if changed {
                    out.events.push(Event::Changed);
                }
                // Only the two of us: others level with us on their own hello.
                self.owed(Some(sender))
            }
        };
        for wire in reply {
            self.seal(auth, &wire, &mut out.frames).await?;
        }
        Ok(())
    }

    /// Adds a part; returns the payload once every part is in.
    fn assemble(
        &self,
        sender: [u8; 32],
        id: Session,
        index: u32,
        total: u32,
        bytes: Vec<u8>,
    ) -> Option<Vec<u8>> {
        let (index, total) = (index as usize, total as usize);
        if total == 0 || index >= total || total > MAX_PAYLOAD / PART + 1 || bytes.len() > PART {
            return None;
        }
        let mut assembling = self.assembling.lock().unwrap();
        let slot = assembling.entry(sender).or_insert_with(|| Assembly {
            id,
            parts: vec![None; total],
            size: 0,
        });
        // A new id (or a changed shape) abandons the old one.
        if slot.id != id || slot.parts.len() != total {
            *slot = Assembly {
                id,
                parts: vec![None; total],
                size: 0,
            };
        }
        if slot.parts[index].is_none() {
            slot.size += bytes.len();
            slot.parts[index] = Some(bytes);
        }
        if slot.parts.iter().any(Option::is_none) {
            return None;
        }
        let whole = assembling.remove(&sender)?;
        Some(whole.parts.into_iter().flatten().flatten().collect())
    }
}
