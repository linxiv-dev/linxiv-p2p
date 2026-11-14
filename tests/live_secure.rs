#![cfg(feature = "auth-keyhive")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::Result;
use automerge::{Automerge, ObjType, ROOT, ReadDoc, transaction::Transactable};
use linxiv_p2p::{
    DeviceIdentity, ShareNode, ShareTicket,
    auth::{AuthIdentity, ProjectAuth, Role},
    live_seal::is_sealed,
    live_secure::{Event, SecureLive},
};

const CHANNEL: &str = "live-doc";

type Heard = Arc<Mutex<Vec<(linxiv_p2p::MemberId, Vec<u8>)>>>;

/// A member device: a p2p node dialed into the relay, its keyhive state, and
/// its end of the encrypted document, wired together the way an app would.
struct Member {
    node: Arc<ShareNode>,
    auth: Arc<ProjectAuth>,
    live: Arc<SecureLive>,
    id: linxiv_p2p::MemberId,
    /// Ephemeral payloads received, with their verified sender.
    heard: Heard,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Member {
    async fn new(dir: &std::path::Path, name: &str) -> Result<(Self, AuthIdentity)> {
        let device = DeviceIdentity::load_or_generate(dir.join(format!("{name}.iroh")))?;
        let identity = AuthIdentity::load_or_generate(dir.join(format!("{name}.kh")))?;
        let member = Self {
            node: Arc::new(ShareNode::bind_local(&device).await?),
            auth: Arc::new(ProjectAuth::new(&identity).await?),
            live: Arc::new(SecureLive::new(
                &identity,
                "proj",
                CHANNEL,
                Automerge::new(),
            )),
            id: identity.member_id(),
            heard: Arc::default(),
            tasks: Vec::new(),
        };
        Ok((member, identity))
    }

    /// Dials the relay and starts pumping frames between lane and engine.
    async fn connect(&mut self, ticket: &ShareTicket) {
        let (node, ticket2) = (self.node.clone(), ticket.clone());
        self.tasks
            .push(tokio::spawn(async move { drop(node.live(&ticket2).await) }));
        let (node, auth, live, heard) = (
            self.node.clone(),
            self.auth.clone(),
            self.live.clone(),
            self.heard.clone(),
        );
        let mut inbox = node.live_messages();
        self.tasks.push(tokio::spawn(async move {
            while let Ok(msg) = inbox.recv().await {
                if !msg.is_remote() || !is_sealed(&msg.bytes) {
                    continue;
                }
                let out = live.receive(&auth, &msg.bytes).await;
                for frame in out.frames {
                    node.live_send(CHANNEL, frame);
                }
                for event in out.events {
                    if let Event::Ephemeral { sender, bytes } = event {
                        heard.lock().unwrap().push((sender, bytes));
                    }
                }
            }
        }));
        let node = self.node.clone();
        eventually("session up", move || node.live_peers(CHANNEL) == 1).await;
        self.send(self.live.hello(&self.auth).await.unwrap());
    }

    fn send(&self, frames: Vec<Vec<u8>>) {
        for frame in frames {
            self.node.live_send(CHANNEL, frame);
        }
    }

    fn text(&self) -> String {
        self.live.read(|doc| match doc.get(ROOT, "text").unwrap() {
            Some((_, obj)) => doc.text(&obj).unwrap(),
            None => String::new(),
        })
    }

    /// Types `text` at the end and tells peers.
    async fn type_text(&self, text: &str) {
        self.live.edit(|doc| append(doc, text));
        self.send(self.live.flush(&self.auth).await.unwrap());
    }
}

/// Adds `text` at the end of `doc`'s text, creating it if need be.
fn append(doc: &mut Automerge, text: &str) {
    doc.transact(|tx| {
        let obj = match tx.get(ROOT, "text")? {
            Some((_, obj)) => obj,
            None => tx.put_object(ROOT, "text", ObjType::Text)?,
        };
        let len = tx.length(&obj);
        tx.splice_text(&obj, len, 0, text)
    })
    .map(|_| ())
    .unwrap()
}

impl Drop for Member {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn eventually(what: &str, cond: impl Fn() -> bool) {
    // Roomy: unoptimized signature checks and automerge are slow, and every
    // member digests every frame.
    for _ in 0..1500 {
        if cond() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Waits until the relay has seen no new frame for half a second; fails if
/// the lane never settles.
async fn quiet(seen: &Arc<Mutex<Vec<Vec<u8>>>>) {
    for _ in 0..40 {
        let before = seen.lock().unwrap().len();
        tokio::time::sleep(Duration::from_millis(500)).await;
        if seen.lock().unwrap().len() == before {
            return;
        }
    }
    panic!("the lane kept chattering");
}

/// Hands `frames` from one engine to another and back until both fall
/// silent: the pipe, minus the network.
async fn shuttle(from: &Member, to: &Member, frames: Vec<Vec<u8>>) {
    let (mut from, mut to, mut frames) = (from, to, frames);
    for _ in 0..50 {
        if frames.is_empty() {
            return;
        }
        let mut replies = Vec::new();
        for frame in &frames {
            replies.extend(to.live.receive(&to.auth, frame).await.frames);
        }
        (from, to, frames) = (to, from, replies);
    }
    panic!("two engines never fell silent");
}

/// A broadcast that never arrives leaves a gap; the next one that does makes
/// the receiver ask its sender, and the pair level up.
#[tokio::test(flavor = "multi_thread")]
async fn a_missed_broadcast_is_repaired() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (alice, _) = Member::new(dir.path(), "alice").await?;
    let (bob, _) = Member::new(dir.path(), "bob").await?;
    alice.auth.create_project("proj").await?;
    admit(&alice, &bob, Role::Edit).await?;
    shuttle(&alice, &bob, alice.live.hello(&alice.auth).await?).await;
    assert_eq!(bob.live.peers(), vec![alice.id]);

    let edit = |text: &'static str| alice.live.edit(|doc| append(doc, text));
    edit("first ");
    let lost = alice.live.flush(&alice.auth).await?;
    assert!(!lost.is_empty());
    edit("second");
    let arrives = alice.live.flush(&alice.auth).await?;
    // Only the second broadcast gets through. It builds on the first.
    shuttle(&alice, &bob, arrives).await;
    assert_eq!(bob.text(), "first second");

    // The same repair runs on a hello, for a loss nothing later reveals.
    edit(" third");
    drop(alice.live.flush(&alice.auth).await?);
    assert_eq!(bob.text(), "first second");
    shuttle(&alice, &bob, alice.live.hello(&alice.auth).await?).await;
    assert_eq!(bob.text(), "first second third");

    // Level again: a broadcast is taken in silence, with nothing sent back.
    edit(" fourth");
    let mut replies = 0;
    for frame in alice.live.flush(&alice.auth).await? {
        replies += bob.live.receive(&bob.auth, &frame).await.frames.len();
    }
    assert_eq!(bob.text(), "first second third fourth");
    assert_eq!(
        replies, 0,
        "a broadcast that applies cleanly needs no answer"
    );
    Ok(())
}

/// Holds for a while: the thing must not happen.
async fn never(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..40 {
        assert!(!cond(), "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn admit(host: &Member, member: &Member, role: Role) -> Result<()> {
    let id = host
        .auth
        .receive_contact_card(&member.auth.contact_card().await?)
        .await?;
    host.auth.add_member("proj", id, role).await?;
    member
        .auth
        .ingest_events(&host.auth.export_events_for(id).await?)
        .await?;
    member
        .auth
        .adopt_project(
            "proj",
            host.auth.doc_id("proj").unwrap(),
            host.auth.group_id("proj"),
        )
        .await?;
    Ok(())
}

/// An editor demoted while typing: what it typed before it knew is discarded
/// by everyone else, so it must not linger on its own screen either.
#[tokio::test(flavor = "multi_thread")]
async fn a_demoted_editor_drops_what_nobody_took() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let relay_device = DeviceIdentity::load_or_generate(dir.path().join("relay.iroh"))?;
    let relay = Arc::new(ShareNode::bind_local(&relay_device).await?);
    relay.register(CHANNEL, Automerge::new());
    let ticket = relay.ticket(CHANNEL)?;

    let (mut alice, _) = Member::new(dir.path(), "alice").await?;
    let (mut bob, _) = Member::new(dir.path(), "bob").await?;
    let (mut carol, _) = Member::new(dir.path(), "carol").await?;
    alice.auth.create_project("proj").await?;
    admit(&alice, &bob, Role::Edit).await?;
    admit(&alice, &carol, Role::Edit).await?;
    alice.connect(&ticket).await;
    alice.type_text("Draft. ").await;
    bob.connect(&ticket).await;
    eventually("bob caught up", || bob.text() == "Draft. ").await;
    bob.type_text("Bob, as an editor. ").await;
    eventually("converged", || {
        alice.text() == bob.text() && alice.text().contains("Bob, as")
    })
    .await;

    // Alice demotes bob; he types once more before the news reaches him.
    // (Once through a merged-in fork, which writes as its own actor, as a
    // post on a stale base does: the engine must know that as his too.)
    alice.auth.set_role("proj", bob.id, Role::Read).await?;
    bob.type_text("Ghost. ").await;
    bob.live.edit(|doc| {
        let mut fork = doc.fork_at(&doc.get_heads()).unwrap();
        append(&mut fork, "Ghost two.");
        doc.merge(&mut fork).unwrap();
    });
    bob.send(bob.live.flush(&bob.auth).await?);
    never("a demoted member's edit was accepted", || {
        alice.text().contains("Ghost")
    })
    .await;
    assert!(bob.text().contains("Ghost"));

    // He learns his role, and says hello.
    bob.auth
        .ingest_events(&alice.auth.export_events_for(bob.id).await?)
        .await?;
    assert_eq!(bob.live.role(&bob.auth).await, Some(Role::Read));
    carol.connect(&ticket).await;
    bob.send(bob.live.hello(&bob.auth).await?);
    eventually("the ghost is gone", || bob.text() == alice.text()).await;
    eventually("carol caught up", || carol.text() == alice.text()).await;

    // What he typed while an editor stays, and he still follows.
    assert!(bob.text().contains("Bob, as an editor. "));
    alice.type_text("More. ").await;
    eventually("bob still follows", || bob.text() == alice.text()).await;
    assert!(bob.text().ends_with("More. "));

    // Promoted again, he types again, and hellos cost him none of it.
    alice.auth.set_role("proj", bob.id, Role::Edit).await?;
    bob.auth
        .ingest_events(&alice.auth.export_events_for(bob.id).await?)
        .await?;
    bob.live.edit(|doc| append(doc, "Back."));
    // Not yet broadcast: alice levels with him while only he has it.
    bob.send(bob.live.hello(&bob.auth).await?);
    never("an editor's unsent typing was dropped", || {
        !bob.text().ends_with("Back.")
    })
    .await;
    bob.send(bob.live.flush(&bob.auth).await?);
    for member in [&alice, &carol] {
        eventually("his edit counts again", || member.text() == bob.text()).await;
    }
    Ok(())
}

/// A reader whose whole document is its own typing meets an editor who has
/// nothing yet. "You lack all of mine" is not "you turned all of mine down".
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_editor_costs_a_reader_nothing() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (alice, _) = Member::new(dir.path(), "alice").await?;
    let (bob, _) = Member::new(dir.path(), "bob").await?;
    alice.auth.create_project("proj").await?;
    admit(&alice, &bob, Role::Edit).await?;
    bob.live.edit(|doc| append(doc, "All mine."));
    alice.auth.set_role("proj", bob.id, Role::Read).await?;
    bob.auth
        .ingest_events(&alice.auth.export_events_for(bob.id).await?)
        .await?;
    assert_eq!(bob.live.role(&bob.auth).await, Some(Role::Read));

    // They meet and level: alice, with no document yet, tells him so.
    shuttle(&alice, &bob, alice.live.hello(&alice.auth).await?).await;
    assert_eq!(bob.live.peers(), vec![alice.id]);
    assert_eq!(alice.live.peers(), vec![bob.id]);
    assert_eq!(alice.text(), "", "a reader's edits are not taken");
    assert_eq!(bob.text(), "All mine.");
    Ok(())
}

/// Three members type into one document through a relay that is not a member
/// and holds no key. The relay sees only sealed frames; a reader's edits and a
/// revoked member's presence both stop counting.
#[tokio::test(flavor = "multi_thread")]
async fn members_sync_through_a_relay_that_cannot_read() -> Result<()> {
    let dir = tempfile::tempdir()?;

    // The relay: a plain node serving an empty placeholder for the channel.
    let relay_device = DeviceIdentity::load_or_generate(dir.path().join("relay.iroh"))?;
    let relay = Arc::new(ShareNode::bind_local(&relay_device).await?);
    relay.register(CHANNEL, Automerge::new());
    let ticket = relay.ticket(CHANNEL)?;
    let seen = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let tap = tokio::spawn({
        let (mut inbox, seen) = (relay.live_messages(), seen.clone());
        async move {
            while let Ok(msg) = inbox.recv().await {
                seen.lock().unwrap().push(msg.bytes.to_vec());
            }
        }
    });

    let (mut alice, _) = Member::new(dir.path(), "alice").await?;
    let (mut bob, _) = Member::new(dir.path(), "bob").await?;
    let (mut carol, _) = Member::new(dir.path(), "carol").await?;
    alice.auth.create_project("proj").await?;
    admit(&alice, &bob, Role::Edit).await?;
    admit(&alice, &carol, Role::Read).await?;
    assert_eq!(carol.live.role(&carol.auth).await, Some(Role::Read));

    // Alice writes before anyone else is around; they catch up on joining.
    alice.connect(&ticket).await;
    alice.type_text("TOP-SECRET draft. ").await;
    bob.connect(&ticket).await;
    carol.connect(&ticket).await;
    let (b, c) = (bob.live.clone(), carol.live.clone());
    eventually("bob caught up", || !bob.text().is_empty()).await;
    eventually("carol caught up", || !carol.text().is_empty()).await;
    assert_eq!(bob.text(), "TOP-SECRET draft. ");
    eventually("everyone knows everyone", move || {
        b.peers().len() == 2 && c.peers().len() == 2
    })
    .await;

    // Live typing, both ways, lands everywhere.
    bob.type_text("Bob adds. ").await;
    alice.type_text("Alice replies.").await;
    for member in [&alice, &bob, &carol] {
        eventually("converged", || {
            let text = member.text();
            text.contains("Bob adds. ") && text.contains("Alice replies.")
        })
        .await;
    }
    eventually("identical", || {
        alice.text() == bob.text() && bob.text() == carol.text()
    })
    .await;

    // One edit is one frame on the lane, however many members there are.
    quiet(&seen).await;
    let before = seen.lock().unwrap().len();
    alice.type_text("+").await;
    for member in [&bob, &carol] {
        eventually("the one frame landed", || member.text().ends_with('+')).await;
    }
    quiet(&seen).await;
    let frames = seen.lock().unwrap().len() - before;
    assert_eq!(
        frames, 1,
        "an edit should cost one frame, not one per member"
    );
    let agreed = alice.text();

    // A reader can follow but not write: its edit stays on its own device.
    carol.type_text("Carol scribbles.").await;
    never("a reader's edit reached an editor", || {
        alice.text().contains("Carol") || bob.text().contains("Carol")
    })
    .await;
    assert_eq!(alice.text(), agreed);
    // And it does not leave the editors asking for it forever.
    quiet(&seen).await;

    // Ephemeral payloads arrive sealed, with a verified sender.
    alice.send(
        alice
            .live
            .ephemeral(&alice.auth, b"cursor@7".to_vec())
            .await?,
    );
    let heard = bob.heard.clone();
    eventually("bob hears alice's cursor", move || {
        heard
            .lock()
            .unwrap()
            .contains(&(alice.id, b"cursor@7".to_vec()))
    })
    .await;

    // A document too big for one message still gets through, in parts.
    let big: String = "lorem ipsum ".repeat(4_000); // ~48 KB, two parts
    alice.type_text(&big).await;
    eventually("big edit on bob", || bob.text().len() > 48_000).await;
    eventually("big edit on carol", || carol.text().len() > 48_000).await;
    assert_eq!(bob.text(), alice.text());

    // Revoke bob. He stays connected to the relay, and goes dark.
    alice.auth.revoke_member("proj", bob.id).await?;
    // (Carol's copy also holds her own discarded scribble, so where the new
    // text lands relative to it is not fixed: look for it, not at the end.)
    alice.type_text(" After bob left.").await;
    eventually("carol still follows", || {
        carol.text().contains(" After bob left.")
    })
    .await;
    never("a revoked member read new text", || {
        bob.text().contains("After bob left")
    })
    .await;
    // And he cannot write back in.
    bob.type_text(" Bob again?").await;
    never("a revoked member's edit was accepted", || {
        alice.text().contains("Bob again") || carol.text().contains("Bob again")
    })
    .await;

    // The relay carried all of it and could read none of it.
    let seen = seen.lock().unwrap();
    assert!(
        seen.len() > 20,
        "the relay saw the traffic ({})",
        seen.len()
    );
    for frame in seen.iter() {
        assert!(is_sealed(frame));
        for secret in [
            &b"TOP-SECRET"[..],
            b"Bob adds",
            b"Alice replies",
            b"cursor@7",
            b"lorem ipsum",
        ] {
            assert!(!frame.windows(secret.len()).any(|w| w == secret));
        }
    }
    assert!(relay.doc(CHANNEL).unwrap().get(ROOT, "text")?.is_none());
    tap.abort();
    Ok(())
}
