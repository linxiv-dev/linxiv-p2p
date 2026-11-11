//! Real-time sealing for live sessions: end-to-end encryption that is cheap
//! per frame.
//!
//! Sealing each frame with keyhive directly would work, and is fast, but
//! keyhive remembers a decryption key for every piece of content it seals or
//! opens, forever, in state that is written out whole. That suits commits
//! and not keystrokes or cursor moves. So keyhive is used once per *sender
//! key*: each sender mints a random
//! symmetric key, wraps it with [`ProjectAuth::encrypt`] (only the project's
//! current members can unwrap it) and announces it in a [`Frame::Key`]. Every
//! payload after that is one XChaCha20-Poly1305 seal under that key plus an
//! Ed25519 signature.
//!
//! What a frame proves, and to whom:
//! - Only members holding the sender key can read it (confidentiality from
//!   everyone else on the pipe, a relaying host included).
//! - It came from `sender` (signature). Members share the symmetric key, so
//!   the signature, not the seal, is what stops a reader forging an editor.
//! - `sender`'s role, looked up at open time, so a revoked or downgraded
//!   member's frames stop counting as soon as this device knows.
//!
//! A sender re-keys whenever membership may have changed
//! ([`ProjectAuth::membership_gen`]), so a removed member loses the stream
//! from the next frame on.
//!
//! Unwrapping a sender key can need keyhive events the receiver has not seen
//! yet (the first wrap after a membership change moves the key tree). A
//! receiver that cannot unwrap sends a signed [`Frame::NeedKey`]; the sender
//! answers with a key frame addressed to it, carrying the events that member
//! is allowed to see. So the pipe heals itself, with no out-of-band sync.

use std::collections::{HashMap, VecDeque};

use ed25519_dalek::{Signature, Signer as _, VerifyingKey};
use n0_error::Result;
use rand::Rng as _;
use serde::{Deserialize, Serialize};

use crate::auth::{AuthIdentity, DecryptError, MemberId, ProjectAuth, Role};
use crate::sync::{seal, unseal};

/// First byte of every sealed frame, so they can share a lane with other
/// ephemeral messages.
pub const MAGIC: u8 = 0xE2;

/// Signature domain; bump on any layout change.
const CONTEXT: &[u8] = b"linxiv/live-seal/v1";

/// Frames held per sender while its key is still on the way.
const MAX_PENDING: usize = 64;
/// Sender keys remembered per sender; older ones are for frames long gone.
const MAX_KEYS: usize = 4;

type KeyId = [u8; 16];

#[derive(Serialize, Deserialize)]
enum Frame {
    /// A sender key, wrapped by keyhive for the project's current members.
    /// Broadcast bare when minted; sent again `to` one member, with the
    /// keyhive `events` it needs to unwrap, when that member asks.
    Key {
        sender: [u8; 32],
        key_id: KeyId,
        wrapped: Vec<u8>,
        to: Option<[u8; 32]>,
        events: Vec<u8>,
        sig: Vec<u8>,
    },
    /// One payload under a sender key. `counter` only ever rises per key.
    Data {
        sender: [u8; 32],
        key_id: KeyId,
        counter: u64,
        sealed: Vec<u8>,
        sig: Vec<u8>,
    },
    /// `from` cannot unwrap `sender`'s key. Signed, because the answer
    /// carries events and only a member may ask for those.
    NeedKey {
        from: [u8; 32],
        sender: [u8; 32],
        key_id: KeyId,
        sig: Vec<u8>,
    },
}

const KIND_KEY: u8 = 0;
const KIND_DATA: u8 = 1;
const KIND_NEED_KEY: u8 = 2;

/// What the signature covers. `channel` pins a frame to one live doc, so it
/// cannot be replayed into another doc of the same project.
#[derive(Serialize)]
struct Signed<'a> {
    context: &'a [u8],
    project: &'a str,
    channel: &'a str,
    kind: u8,
    /// Who signs.
    signer: &'a [u8; 32],
    key_id: &'a KeyId,
    counter: u64,
    /// Addressee of a key frame; the key's owner in a key request.
    other: Option<&'a [u8; 32]>,
    body: &'a [u8],
    events: &'a [u8],
}

fn encode(frame: &Frame) -> Vec<u8> {
    let mut out = vec![MAGIC];
    out.extend(postcard::to_stdvec(frame).expect("frame encodes"));
    out
}

/// Seals bytes for storage under a device-local key (the key-store DEK), so
/// an encrypted document is not left in the clear on disk.
pub fn seal_at_rest(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    seal(key, plain)
}

/// Inverse of [`seal_at_rest`]; `None` for a wrong key or damaged bytes.
pub fn open_at_rest(key: &[u8; 32], sealed: &[u8]) -> Option<Vec<u8>> {
    unseal(key, sealed).ok()
}

/// True for bytes that claim to be a sealed frame.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.first() == Some(&MAGIC)
}

/// A payload that opened, and what its sender is allowed to do right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    pub sender: MemberId,
    pub role: Role,
    pub bytes: Vec<u8>,
}

/// Why a frame was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rejected {
    /// Not a sealed frame, or one that does not parse.
    Malformed,
    /// The signature does not match the claimed sender.
    BadSignature,
    /// The sender has no role on this project (never had, or was revoked).
    NotMember,
    /// A counter at or below one already seen under this key.
    Replay,
    /// The seal does not open under the key the frame names.
    BadSeal,
    /// A key frame addressed to this device that still does not unwrap: it
    /// is not (or no longer) a member, or joined after the key was wrapped.
    NoAccess,
    /// This device does not know the project.
    UnknownProject,
}

/// The outcome of [`LiveSealer::open`].
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    /// Payloads now readable, in order. A data frame yields one; a key frame
    /// yields whatever was waiting for it (often none).
    Payloads(Vec<Payload>),
    /// The sender's key is missing or does not unwrap yet; send this to ask
    /// for it. Data frames are held meanwhile.
    NeedKey(Vec<u8>),
    /// A member asked for a key. `Some` is our answer to send; `None` when
    /// the key is someone else's or one we no longer hold.
    KeyWanted(Option<Vec<u8>>),
    /// A key frame addressed to another member.
    NotForUs,
    Rejected(Rejected),
}

/// A sealed frame ready to send, preceded by the key frame peers need first
/// when the sender key is new.
#[derive(Debug)]
pub struct Sealed {
    pub key_frame: Option<Vec<u8>>,
    pub frame: Vec<u8>,
}

struct SendKey {
    id: KeyId,
    key: [u8; 32],
    counter: u64,
    /// The keyhive-wrapped key, kept to answer [`Frame::NeedKey`].
    wrapped: Vec<u8>,
    /// The broadcast key frame.
    frame: Vec<u8>,
    /// [`ProjectAuth::membership_gen`] when the key was wrapped.
    membership: u64,
}

struct RecvKey {
    key: [u8; 32],
    last: Option<u64>,
}

#[derive(Default)]
struct Inbox {
    /// Newest last.
    keys: VecDeque<(KeyId, RecvKey)>,
    /// Data frames waiting for a key: `(key id, counter, sealed)`.
    pending: VecDeque<(KeyId, u64, Vec<u8>)>,
}

/// Seals and opens one device's frames for one channel of one project.
pub struct LiveSealer {
    project: String,
    channel: String,
    identity: AuthIdentity,
    /// Newest last; older keys are kept to answer late requests.
    send: futures::lock::Mutex<VecDeque<SendKey>>,
    recv: std::sync::Mutex<HashMap<[u8; 32], Inbox>>,
}

impl std::fmt::Debug for LiveSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LiveSealer({}/{})", self.project, self.channel)
    }
}

impl LiveSealer {
    /// `project` is the keyhive project whose members may read; `channel`
    /// names the stream within it (a live doc id).
    pub fn new(identity: &AuthIdentity, project: &str, channel: &str) -> Self {
        Self {
            project: project.to_string(),
            channel: channel.to_string(),
            identity: identity.clone(),
            send: Default::default(),
            recv: Default::default(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn signed(
        &self,
        kind: u8,
        signer: &[u8; 32],
        key_id: &KeyId,
        counter: u64,
        other: Option<&[u8; 32]>,
        body: &[u8],
        events: &[u8],
    ) -> Vec<u8> {
        postcard::to_stdvec(&Signed {
            context: CONTEXT,
            project: &self.project,
            channel: &self.channel,
            kind,
            signer,
            key_id,
            counter,
            other,
            body,
            events,
        })
        .expect("signed header encodes")
    }

    fn me(&self) -> [u8; 32] {
        self.identity.member_id().0
    }

    fn sign(&self, signed: &[u8]) -> Vec<u8> {
        self.identity.signing_key().sign(signed).to_bytes().to_vec()
    }

    /// A key frame for `key_id`: broadcast and bare, or addressed with events.
    fn key_frame_for(
        &self,
        key_id: KeyId,
        wrapped: &[u8],
        to: Option<[u8; 32]>,
        events: Vec<u8>,
    ) -> Vec<u8> {
        let sender = self.me();
        let sig =
            self.sign(&self.signed(KIND_KEY, &sender, &key_id, 0, to.as_ref(), wrapped, &events));
        encode(&Frame::Key {
            sender,
            key_id,
            wrapped: wrapped.to_vec(),
            to,
            events,
            sig,
        })
    }

    /// Mints and wraps a fresh sender key: the one keyhive operation.
    async fn rekey(&self, auth: &ProjectAuth) -> Result<SendKey> {
        // Read before wrapping: a change landing mid-wrap re-keys next time.
        let membership = auth.membership_gen();
        let (id, key): (KeyId, [u8; 32]) = {
            let mut rng = rand::thread_rng();
            (rng.r#gen(), rng.r#gen())
        };
        let wrapped = auth.encrypt(&self.project, &key).await?;
        let frame = self.key_frame_for(id, &wrapped, None, Vec::new());
        Ok(SendKey {
            id,
            key,
            counter: 0,
            wrapped,
            frame,
            membership,
        })
    }

    /// The current sender key, re-keyed first if there is none or membership
    /// moved. The flag says a new key frame must go out.
    async fn current<'a>(
        &self,
        auth: &ProjectAuth,
        send: &'a mut VecDeque<SendKey>,
    ) -> Result<(&'a mut SendKey, bool)> {
        let stale = send
            .back()
            .is_none_or(|k| k.membership != auth.membership_gen());
        if stale {
            if send.len() == MAX_KEYS {
                send.pop_front();
            }
            send.push_back(self.rekey(auth).await?);
        }
        Ok((send.back_mut().expect("just ensured"), stale))
    }

    /// Seals `payload` for the project's current members.
    pub async fn seal(&self, auth: &ProjectAuth, payload: &[u8]) -> Result<Sealed> {
        let mut send = self.send.lock().await;
        let (key, fresh) = self.current(auth, &mut send).await?;
        key.counter += 1;
        let sealed = seal(&key.key, payload);
        let sender = self.me();
        let sig =
            self.sign(&self.signed(KIND_DATA, &sender, &key.id, key.counter, None, &sealed, &[]));
        let frame = encode(&Frame::Data {
            sender,
            key_id: key.id,
            counter: key.counter,
            sealed,
            sig,
        });
        Ok(Sealed {
            key_frame: fresh.then(|| key.frame.clone()),
            frame,
        })
    }

    /// This sender's broadcast key frame, minting a key if there is none or
    /// membership moved. Send it when a peer joins, to spare it the
    /// [`Opened::NeedKey`] round trip.
    pub async fn key_frame(&self, auth: &ProjectAuth) -> Result<Vec<u8>> {
        let mut send = self.send.lock().await;
        Ok(self.current(auth, &mut send).await?.0.frame.clone())
    }

    fn need_key(&self, sender: [u8; 32], key_id: KeyId) -> Vec<u8> {
        let from = self.me();
        let sig =
            self.sign(&self.signed(KIND_NEED_KEY, &from, &key_id, 0, Some(&sender), &[], &[]));
        encode(&Frame::NeedKey {
            from,
            sender,
            key_id,
            sig,
        })
    }

    /// Opens a frame from the pipe.
    pub async fn open(&self, auth: &ProjectAuth, bytes: &[u8]) -> Opened {
        let frame = match bytes.split_first() {
            Some((&MAGIC, body)) => postcard::from_bytes::<Frame>(body),
            _ => return Opened::Rejected(Rejected::Malformed),
        };
        match frame {
            Err(_) => Opened::Rejected(Rejected::Malformed),
            Ok(Frame::NeedKey {
                from,
                sender,
                key_id,
                sig,
            }) => {
                let signed = self.signed(KIND_NEED_KEY, &from, &key_id, 0, Some(&sender), &[], &[]);
                match self.vouch(auth, &from, &signed, &sig).await {
                    Ok(_) => self.key_wanted(auth, from, sender, key_id).await,
                    Err(why) => Opened::Rejected(why),
                }
            }
            Ok(Frame::Key {
                sender,
                key_id,
                wrapped,
                to,
                events,
                sig,
            }) => {
                let signed = self.signed(
                    KIND_KEY,
                    &sender,
                    &key_id,
                    0,
                    to.as_ref(),
                    &wrapped,
                    &events,
                );
                let role = match self.vouch(auth, &sender, &signed, &sig).await {
                    Ok(role) => role,
                    Err(why) => return Opened::Rejected(why),
                };
                if to.is_some_and(|to| to != self.me()) {
                    return Opened::NotForUs;
                }
                if !events.is_empty() {
                    // Stuck events are not fatal: the unwrap below is the test.
                    let _ = auth.ingest_events(&events).await;
                }
                let key = match auth.decrypt(&self.project, &wrapped).await {
                    Ok(key) => key,
                    Err(DecryptError::UnknownProject) => {
                        return Opened::Rejected(Rejected::UnknownProject);
                    }
                    // A bare key frame we cannot unwrap: ask for the events.
                    Err(DecryptError::KeyNotFound) if to.is_none() => {
                        return Opened::NeedKey(self.need_key(sender, key_id));
                    }
                    Err(DecryptError::KeyNotFound) => {
                        return Opened::Rejected(Rejected::NoAccess);
                    }
                    Err(DecryptError::Other(_)) => return Opened::Rejected(Rejected::Malformed),
                };
                let Ok(key) = <[u8; 32]>::try_from(key) else {
                    return Opened::Rejected(Rejected::Malformed);
                };
                Opened::Payloads(self.install(sender, key_id, key, role))
            }
            Ok(Frame::Data {
                sender,
                key_id,
                counter,
                sealed,
                sig,
            }) => {
                let signed = self.signed(KIND_DATA, &sender, &key_id, counter, None, &sealed, &[]);
                let role = match self.vouch(auth, &sender, &signed, &sig).await {
                    Ok(role) => role,
                    Err(why) => return Opened::Rejected(why),
                };
                let mut recv = self.recv.lock().unwrap();
                let inbox = recv.entry(sender).or_default();
                let Some((_, key)) = inbox.keys.iter_mut().find(|(id, _)| *id == key_id) else {
                    if inbox.pending.len() == MAX_PENDING {
                        inbox.pending.pop_front();
                    }
                    inbox.pending.push_back((key_id, counter, sealed));
                    return Opened::NeedKey(self.need_key(sender, key_id));
                };
                match unseal_next(key, counter, &sealed) {
                    Ok(bytes) => Opened::Payloads(vec![Payload {
                        sender: MemberId(sender),
                        role,
                        bytes,
                    }]),
                    Err(why) => Opened::Rejected(why),
                }
            }
        }
    }

    /// Checks the signature, then the sender's standing on the project.
    async fn vouch(
        &self,
        auth: &ProjectAuth,
        sender: &[u8; 32],
        signed: &[u8],
        sig: &[u8],
    ) -> std::result::Result<Role, Rejected> {
        let key = VerifyingKey::from_bytes(sender).map_err(|_| Rejected::BadSignature)?;
        let sig = Signature::from_slice(sig).map_err(|_| Rejected::BadSignature)?;
        key.verify_strict(signed, &sig)
            .map_err(|_| Rejected::BadSignature)?;
        match auth.query_access(&self.project, MemberId(*sender)).await {
            Ok(Some(role)) => Ok(role),
            Ok(None) => Err(Rejected::NotMember),
            Err(_) => Err(Rejected::UnknownProject),
        }
    }

    /// Records a sender key and opens whatever was waiting for it.
    fn install(&self, sender: [u8; 32], key_id: KeyId, key: [u8; 32], role: Role) -> Vec<Payload> {
        let mut recv = self.recv.lock().unwrap();
        let inbox = recv.entry(sender).or_default();
        if !inbox.keys.iter().any(|(id, _)| *id == key_id) {
            if inbox.keys.len() == MAX_KEYS {
                inbox.keys.pop_front();
            }
            inbox.keys.push_back((key_id, RecvKey { key, last: None }));
        }
        let (ready, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut inbox.pending)
            .into_iter()
            .partition(|(id, ..)| *id == key_id);
        inbox.pending = waiting.into();
        let key = &mut inbox
            .keys
            .iter_mut()
            .find(|(id, _)| *id == key_id)
            .expect("just installed")
            .1;
        ready
            .into_iter()
            .filter_map(|(_, counter, sealed)| unseal_next(key, counter, &sealed).ok())
            .map(|bytes| Payload {
                sender: MemberId(sender),
                role,
                bytes,
            })
            .collect()
    }

    /// Answers a member's request for one of our keys with a key frame
    /// addressed to it, carrying the events it may see.
    async fn key_wanted(
        &self,
        auth: &ProjectAuth,
        from: [u8; 32],
        sender: [u8; 32],
        key_id: KeyId,
    ) -> Opened {
        if sender != self.me() {
            return Opened::KeyWanted(None);
        }
        let wrapped = {
            let send = self.send.lock().await;
            send.iter()
                .find(|k| k.id == key_id)
                .map(|k| k.wrapped.clone())
        };
        let Some(wrapped) = wrapped else {
            return Opened::KeyWanted(None);
        };
        let events = auth
            .export_events_for(MemberId(from))
            .await
            .unwrap_or_default();
        Opened::KeyWanted(Some(self.key_frame_for(
            key_id,
            &wrapped,
            Some(from),
            events,
        )))
    }
}

fn unseal_next(
    key: &mut RecvKey,
    counter: u64,
    sealed: &[u8],
) -> std::result::Result<Vec<u8>, Rejected> {
    if key.last.is_some_and(|last| counter <= last) {
        return Err(Rejected::Replay);
    }
    let bytes = unseal(&key.key, sealed).map_err(|_| Rejected::BadSeal)?;
    key.last = Some(counter);
    Ok(bytes)
}
