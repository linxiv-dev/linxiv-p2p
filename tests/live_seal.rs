#![cfg(feature = "auth-keyhive")]

use std::time::Instant;

use anyhow::Result;
use linxiv_p2p::{
    auth::{AuthIdentity, ProjectAuth, Role},
    live_seal::{LiveSealer, Opened, Payload, Rejected, is_sealed},
};

/// One device: its capability state and its sealer for the shared channel.
struct Peer {
    auth: ProjectAuth,
    sealer: LiveSealer,
    id: linxiv_p2p::MemberId,
}

impl Peer {
    async fn new(dir: &std::path::Path, name: &str) -> Result<Self> {
        let identity = AuthIdentity::load_or_generate(dir.join(format!("{name}.key")))?;
        Ok(Self {
            auth: ProjectAuth::new(&identity).await?,
            sealer: LiveSealer::new(&identity, "proj", "doc-1"),
            id: identity.member_id(),
        })
    }

    async fn seal(&self, payload: &[u8]) -> linxiv_p2p::live_seal::Sealed {
        self.sealer.seal(&self.auth, payload).await.unwrap()
    }

    async fn open(&self, frame: &[u8]) -> Opened {
        self.sealer.open(&self.auth, frame).await
    }

    /// Opens a frame that must yield exactly one payload.
    async fn read(&self, frame: &[u8]) -> Payload {
        match self.open(frame).await {
            Opened::Payloads(mut p) if p.len() == 1 => p.remove(0),
            other => panic!("expected one payload, got {other:?}"),
        }
    }
}

/// Alice hosts `proj`; `member` is granted `role` and brought up to date.
async fn admit(alice: &Peer, member: &Peer, role: Role) -> Result<()> {
    let id = alice
        .auth
        .receive_contact_card(&member.auth.contact_card().await?)
        .await?;
    alice.auth.add_member("proj", id, role).await?;
    member
        .auth
        .ingest_events(&alice.auth.export_events_for(id).await?)
        .await?;
    member
        .auth
        .adopt_project(
            "proj",
            alice.auth.doc_id("proj").unwrap(),
            alice.auth.group_id("proj"),
        )
        .await?;
    Ok(())
}

/// Carries one frame from `from` to `to` as the pipe would, playing the key
/// request and its answer when `to` cannot unwrap `from`'s key yet.
async fn deliver(from: &Peer, to: &Peer, frame: &[u8]) -> Opened {
    match to.open(frame).await {
        Opened::NeedKey(ask) => match from.open(&ask).await {
            Opened::KeyWanted(Some(key)) => to.open(&key).await,
            other => other,
        },
        other => other,
    }
}

/// Like [`deliver`], for a frame that must come out as exactly one payload.
async fn carry(from: &Peer, to: &Peer, frame: &[u8]) -> Payload {
    match deliver(from, to, frame).await {
        Opened::Payloads(mut p) if p.len() == 1 => p.remove(0),
        other => panic!("expected one payload, got {other:?}"),
    }
}

/// Alice hosts `proj`, bob edits, carol reads. Nobody has synced since they
/// were admitted: the pipe has to bring them whatever keyhive needs.
async fn trio() -> Result<(tempfile::TempDir, Peer, Peer, Peer)> {
    let dir = tempfile::tempdir()?;
    let alice = Peer::new(dir.path(), "alice").await?;
    let bob = Peer::new(dir.path(), "bob").await?;
    let carol = Peer::new(dir.path(), "carol").await?;
    alice.auth.create_project("proj").await?;
    admit(&alice, &bob, Role::Edit).await?;
    admit(&alice, &carol, Role::Read).await?;
    Ok((dir, alice, bob, carol))
}

#[tokio::test(flavor = "multi_thread")]
async fn members_exchange_frames_and_roles_ride_along() -> Result<()> {
    let (_dir, alice, bob, carol) = trio().await?;

    // The first frame comes with its key; later ones are just the frame.
    let first = alice.seal(b"hello").await;
    let key = first.key_frame.expect("a new sender key is announced");
    assert!(is_sealed(&key) && is_sealed(&first.frame));
    assert_eq!(deliver(&alice, &bob, &key).await, Opened::Payloads(vec![]));
    let got = bob.read(&first.frame).await;
    assert_eq!(
        (got.sender, got.role, got.bytes.as_slice()),
        (alice.id, Role::Admin, &b"hello"[..])
    );
    let second = alice.seal(b"again").await;
    assert!(second.key_frame.is_none(), "membership unchanged: same key");
    assert_eq!(bob.read(&second.frame).await.bytes, b"again");
    // Nothing of the payload is visible on the wire.
    assert!(!first.frame.windows(5).any(|w| w == b"hello"));

    // A reader can read, and what it sends is labelled as a reader's.
    assert_eq!(carry(&alice, &carol, &first.frame).await.bytes, b"hello");
    let from_carol = carol.seal(b"ack").await;
    deliver(&carol, &alice, &from_carol.key_frame.unwrap()).await;
    assert_eq!(alice.read(&from_carol.frame).await.role, Role::Read);
    let from_bob = bob.seal(b"edit").await;
    deliver(&bob, &alice, &from_bob.key_frame.unwrap()).await;
    assert_eq!(alice.read(&from_bob.frame).await.role, Role::Edit);
    // Members who never talked to each other directly: carol hears bob.
    assert_eq!(carry(&bob, &carol, &from_bob.frame).await.bytes, b"edit");
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_late_peer_asks_for_the_key_and_loses_nothing() -> Result<()> {
    let (_dir, alice, bob, carol) = trio().await?;
    let one = alice.seal(b"one").await;
    let two = alice.seal(b"two").await;

    // Bob never saw the key frame: both frames are held, and he asks.
    let Opened::NeedKey(ask) = bob.open(&one.frame).await else {
        panic!("expected a key request");
    };
    assert!(matches!(bob.open(&two.frame).await, Opened::NeedKey(_)));
    // Only the key's owner answers, and only the asker can use the answer.
    assert_eq!(carol.open(&ask).await, Opened::KeyWanted(None));
    let Opened::KeyWanted(Some(key)) = alice.open(&ask).await else {
        panic!("alice should supply her key");
    };
    assert_eq!(carol.open(&key).await, Opened::NotForUs);
    // The key releases what was waiting, in order.
    let Opened::Payloads(held) = bob.open(&key).await else {
        panic!("expected the held payloads");
    };
    let held: Vec<&[u8]> = held.iter().map(|p| p.bytes.as_slice()).collect();
    assert_eq!(held, [&b"one"[..], &b"two"[..]]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn forged_replayed_and_outside_frames_are_rejected() -> Result<()> {
    let (dir, alice, bob, carol) = trio().await?;
    let sealed = alice.seal(b"payload").await;
    let key = sealed.key_frame.unwrap();
    deliver(&alice, &bob, &key).await;

    // Any flipped byte of a data frame is caught: by the parser, the
    // signature (checked before anything else) or the seal.
    for i in 1..sealed.frame.len() {
        let mut bad = sealed.frame.clone();
        bad[i] ^= 0x01;
        let got = bob.open(&bad).await;
        assert!(
            matches!(got, Opened::Rejected(_)),
            "tampered byte {i} was not rejected: {got:?}"
        );
    }
    assert_eq!(bob.read(&sealed.frame).await.bytes, b"payload");
    assert_eq!(
        bob.open(&sealed.frame).await,
        Opened::Rejected(Rejected::Replay)
    );
    assert_eq!(
        bob.open(b"{\"not\":\"sealed\"}").await,
        Opened::Rejected(Rejected::Malformed)
    );

    // The same frame on another channel of the project does not verify.
    let elsewhere = LiveSealer::new(
        &AuthIdentity::load_or_generate(dir.path().join("bob.key"))?,
        "proj",
        "doc-2",
    );
    assert_eq!(
        elsewhere.open(&bob.auth, &key).await,
        Opened::Rejected(Rejected::BadSignature)
    );

    // A reader holds alice's key but not her signature: whatever it sends
    // arrives as its own, with its own role.
    let carols = carol.seal(b"i am alice").await;
    let got = carry(&carol, &bob, &carols.frame).await;
    assert_eq!((got.sender, got.role), (carol.id, Role::Read));

    // An outsider on the same pipe: no project, no role, no payload, and no
    // events for the asking.
    let mallory = Peer::new(dir.path(), "mallory").await?;
    assert_eq!(
        mallory.open(&key).await,
        Opened::Rejected(Rejected::UnknownProject)
    );
    mallory.auth.create_project("proj").await?;
    let noise = mallory.seal(b"let me in").await;
    assert_eq!(
        bob.open(&noise.key_frame.unwrap()).await,
        Opened::Rejected(Rejected::NotMember)
    );
    assert_eq!(
        bob.open(&noise.frame).await,
        Opened::Rejected(Rejected::NotMember)
    );
    // Nor can it get anywhere holding a member's frame.
    assert_eq!(
        mallory.open(&sealed.frame).await,
        Opened::Rejected(Rejected::NotMember)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_rekeys_and_cuts_both_directions() -> Result<()> {
    let (_dir, alice, bob, carol) = trio().await?;
    let before = alice.seal(b"while bob was in").await;
    let old_key = before.key_frame.unwrap();
    for peer in [&bob, &carol] {
        deliver(&alice, peer, &old_key).await;
        assert_eq!(peer.read(&before.frame).await.bytes, b"while bob was in");
    }

    alice.auth.revoke_member("proj", bob.id).await?;

    // The next frame comes under a new key, wrapped for the new membership.
    let after = alice.seal(b"after bob left").await;
    let new_key = after.key_frame.expect("membership moved: re-keyed");
    assert_ne!(new_key, old_key);
    // Carol gets it, and with it the news that bob is out.
    deliver(&alice, &carol, &new_key).await;
    assert_eq!(carol.read(&after.frame).await.bytes, b"after bob left");
    assert_eq!(carol.auth.query_access("proj", bob.id).await?, None);
    // Bob cannot unwrap it, and alice will not help: the stream is dark.
    assert_eq!(
        deliver(&alice, &bob, &new_key).await,
        Opened::Rejected(Rejected::NotMember)
    );
    assert!(matches!(bob.open(&after.frame).await, Opened::NeedKey(_)));

    // And what bob still sends no longer counts for anyone.
    let stale = bob.seal(b"still here?").await;
    for peer in [&alice, &carol] {
        assert_eq!(
            peer.open(&stale.frame).await,
            Opened::Rejected(Rejected::NotMember)
        );
    }
    Ok(())
}

/// Revocation after every member has already sealed something: each of them
/// moved the key tree, and the survivors must still follow the re-key.
#[tokio::test(flavor = "multi_thread")]
async fn revocation_after_everyone_has_spoken() -> Result<()> {
    let (_dir, alice, bob, carol) = trio().await?;
    let peers = [&alice, &bob, &carol];
    for from in peers {
        let sealed = from.seal(b"hi").await;
        for to in peers {
            if to.id != from.id {
                assert_eq!(carry(from, to, &sealed.frame).await.bytes, b"hi");
            }
        }
    }

    alice.auth.revoke_member("proj", bob.id).await?;
    let after = alice.seal(b"after bob left").await;
    let got = deliver(&alice, &carol, &after.key_frame.clone().unwrap()).await;
    println!("carol on alice's new key: {got:?}");
    assert_eq!(carol.read(&after.frame).await.bytes, b"after bob left");
    // And the survivors still hear each other.
    let reply = carol.seal(b"still here").await;
    assert_eq!(
        carry(&carol, &alice, &reply.frame).await.bytes,
        b"still here"
    );
    assert!(matches!(
        deliver(&alice, &bob, &after.frame).await,
        Opened::Rejected(Rejected::NotMember)
    ));
    Ok(())
}

/// The point of the exercise: a frame must cost far less than what a keyhive
/// seal with its state write used to.
#[tokio::test(flavor = "multi_thread")]
async fn a_frame_is_cheap() -> Result<()> {
    let (_dir, alice, bob, _carol) = trio().await?;
    let payload = vec![7u8; 200]; // about one keystroke's automerge change
    let warm = alice.seal(&payload).await;
    deliver(&alice, &bob, &warm.key_frame.unwrap()).await;
    bob.read(&warm.frame).await;

    const N: u32 = 500;
    let mut frames = Vec::new();
    let t = Instant::now();
    for _ in 0..N {
        frames.push(alice.seal(&payload).await.frame);
    }
    let seal = t.elapsed() / N;
    let t = Instant::now();
    for frame in &frames {
        bob.read(frame).await;
    }
    let open = t.elapsed() / N;
    let t = Instant::now();
    for _ in 0..50 {
        alice.auth.encrypt("proj", &payload).await?;
    }
    let keyhive = t.elapsed() / 50;
    println!(
        "per frame: seal {seal:?}, open {open:?} (keyhive seal, no state write: {keyhive:?}) | {} bytes on the wire for a {} byte payload",
        frames[0].len(),
        payload.len()
    );
    // Loose enough for an unoptimized build, where signature checks crawl;
    // run with --release for the real figures.
    assert!(seal.as_millis() < 50 && open.as_millis() < 50);
    Ok(())
}
