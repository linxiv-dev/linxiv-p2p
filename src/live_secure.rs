//! End-to-end encrypted live documents: automerge sync between members, with
//! every message sealed by [`crate::live_seal`] and carried on a live
//! session's ephemeral lane.
//!
//! The lane is a broadcast that the host relays without reading, so the host
//! needs no key and need not be a member. Members find each other with a
//! sealed hello, then run ordinary automerge sync pairwise; a late joiner
//! catches up and a keystroke propagates by the same mechanism. Edits from a
//! member without the Edit role are discarded on receipt.
//!
//! [`SecureLive`] does no I/O. Feed it frames from the lane and send what it
//! hands back.

use std::collections::HashMap;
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
use crate::live_seal::{LiveSealer, Opened, Payload};

/// Payloads above this are split, leaving room for the seal inside one
/// ephemeral message.
const PART: usize = crate::sync::MAX_EPHEMERAL / 2;
/// Largest reassembled payload accepted.
const MAX_PAYLOAD: usize = 64 * 1024 * 1024;
/// A peer not heard from for this long is dropped; hellos keep it alive.
const PEER_TTL: Duration = Duration::from_secs(90);

type Session = [u8; 8];

#[derive(Serialize, Deserialize)]
enum Wire {
    /// "I am here." `session` changes when the sender restarts, which tells
    /// peers to forget what they believed it had.
    Hello { session: Session },
    /// One automerge sync message, for `to` alone.
    Sync { to: [u8; 32], msg: Vec<u8> },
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
pub struct SecureLive {
    sealer: LiveSealer,
    project: String,
    me: MemberId,
    session: Session,
    doc: Mutex<Automerge>,
    peers: Mutex<HashMap<[u8; 32], Peer>>,
    /// One split payload in flight per sender.
    assembling: Mutex<HashMap<[u8; 32], Assembly>>,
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
            peers: Mutex::default(),
            assembling: Mutex::default(),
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
        f(&mut self.doc.lock().unwrap())
    }

    /// Members currently in the conversation.
    pub fn peers(&self) -> Vec<MemberId> {
        let mut peers = self.peers.lock().unwrap();
        peers.retain(|_, p| p.heard.elapsed() < PEER_TTL);
        peers.keys().map(|id| MemberId(*id)).collect()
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
        // Lock order: doc, then peers.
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

    /// Frames telling peers about local changes. Call after [`Self::edit`].
    pub async fn flush(&self, auth: &ProjectAuth) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        for wire in self.owed(None) {
            self.seal(auth, &wire, &mut out).await?;
        }
        Ok(out)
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
            Opened::NotForUs | Opened::Rejected(_) => return out,
        };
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
                            // Whatever was in flight has had its chance.
                            peer.state.in_flight = false;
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
                self.owed(Some(sender))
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
                    let Some(peer) = peers.get_mut(&sender) else {
                        // No hello yet: it will come, and sync restarts then.
                        return Ok(());
                    };
                    peer.heard = Instant::now();
                    let before = doc.get_heads();
                    doc.receive_sync_message(&mut peer.state, msg)
                        .std_context("applying sync message")?;
                    doc.get_heads() != before
                };
                if changed {
                    out.events.push(Event::Changed);
                    // Everyone else is now behind us.
                    self.owed(None)
                } else {
                    self.owed(Some(sender))
                }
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
