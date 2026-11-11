use anyhow::Result;
use automerge::{Automerge, ObjType, ROOT, ReadDoc, transaction::Transactable};
use linxiv_p2p::{DeviceIdentity, ShareNode, ShareTicket};

#[test]
fn identity_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("device.key");
    let first = DeviceIdentity::load_or_generate(&path).unwrap();
    let second = DeviceIdentity::load_or_generate(&path).unwrap();
    assert_eq!(first.endpoint_id(), second.endpoint_id());
}

#[test]
fn ticket_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let identity = DeviceIdentity::load_or_generate(dir.path().join("k")).unwrap();
    let ticket = ShareTicket::new(identity.endpoint_id(), "project-42");
    let s = ticket.to_string();
    let parsed: ShareTicket = s.parse().unwrap();
    assert_eq!(ticket, parsed);
    assert_eq!(parsed.project_id(), "project-42");
    assert_eq!(parsed.endpoint_id(), identity.endpoint_id());
}

#[tokio::test(flavor = "multi_thread")]
async fn discovery_ticket_drops_direct_addrs() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let identity = DeviceIdentity::load_or_generate(dir.path().join("k"))?;

    // discovery-bound: relay-only when a relay is known, full addr otherwise
    // (offline test env has no relay). Either way the ticket stays dialable.
    // The relay-only-vs-fallback split itself is unit-tested in sync.rs.
    let node = ShareNode::bind(&identity).await?;
    node.register("proj", Automerge::new());
    let ticket = node.ticket("proj")?;
    let addr = ticket.endpoint_addr();
    assert!(!addr.is_empty(), "ticket must carry >0 transport addrs");
    if addr.relay_urls().next().is_some() {
        assert_eq!(addr.ip_addrs().count(), 0, "relay known: no LAN/VPN leak");
    }
    println!(
        "discovery ticket ({} chars): {ticket}",
        ticket.to_string().len()
    );
    node.shutdown().await?;

    // bind_local peers must dial the full addr, so the ticket keeps it.
    let node = ShareNode::bind_local(&identity).await?;
    node.register("proj", Automerge::new());
    let ticket = node.ticket("proj")?;
    assert!(ticket.endpoint_addr().ip_addrs().count() > 0);
    println!(
        "local ticket ({} chars): {ticket}",
        ticket.to_string().len()
    );
    node.shutdown().await?;
    Ok(())
}

fn get_str(doc: &Automerge, key: &str) -> Option<String> {
    doc.get(ROOT, key)
        .unwrap()
        .and_then(|(v, _)| v.into_string().ok())
}

#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_sync() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let host_identity = DeviceIdentity::load_or_generate(dir.path().join("host.key"))?;
    let guest_identity = DeviceIdentity::load_or_generate(dir.path().join("guest.key"))?;
    // bind_local: no relays or discovery, tickets carry direct socket addrs.
    let host = ShareNode::bind_local(&host_identity).await?;
    let guest = ShareNode::bind_local(&guest_identity).await?;

    let mut doc = Automerge::new();
    doc.transact(|tx| {
        tx.put(ROOT, "title", "Shared Project")?;
        tx.put_object(ROOT, "papers", ObjType::List)?;
        Ok::<_, automerge::AutomergeError>(())
    })
    .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    host.register("proj", doc);

    // ticket round-trips through its string form, like a real paste.
    let ticket: ShareTicket = host.ticket("proj")?.to_string().parse()?;
    guest.join(&ticket).await?;

    let guest_doc = guest.doc("proj").expect("guest has the project after join");
    assert_eq!(
        get_str(&guest_doc, "title").as_deref(),
        Some("Shared Project")
    );

    // edit both sides, re-sync, converge.
    host.with_doc("proj", |d| {
        d.transact(|tx| tx.put(ROOT, "host_edit", "from host"))
            .map(|_| ())
            .unwrap();
    })
    .unwrap();
    guest
        .with_doc("proj", |d| {
            d.transact(|tx| tx.put(ROOT, "guest_edit", "from guest"))
                .map(|_| ())
                .unwrap();
        })
        .unwrap();

    guest.join(&ticket).await?;

    for (name, node) in [("host", &host), ("guest", &guest)] {
        let doc = node.doc("proj").unwrap();
        assert_eq!(
            get_str(&doc, "host_edit").as_deref(),
            Some("from host"),
            "{name} is missing the host edit"
        );
        assert_eq!(
            get_str(&doc, "guest_edit").as_deref(),
            Some("from guest"),
            "{name} is missing the guest edit"
        );
        assert_eq!(get_str(&doc, "title").as_deref(), Some("Shared Project"));
    }

    guest.shutdown().await?;
    host.shutdown().await?;
    Ok(())
}

/// A peer that dials a project's read-only name follows it live; what it
/// writes stays on its own device, and the lane settles regardless.
#[tokio::test(flavor = "multi_thread")]
async fn read_only_alias_follows_but_cannot_write() -> Result<()> {
    use std::sync::Arc;
    let dir = tempfile::tempdir()?;
    let mut nodes = Vec::new();
    for name in ["host", "viewer", "editor"] {
        let identity = DeviceIdentity::load_or_generate(dir.path().join(name))?;
        nodes.push(Arc::new(ShareNode::bind_local(&identity).await?));
    }
    let [host, viewer, editor] = [nodes[0].clone(), nodes[1].clone(), nodes[2].clone()];
    let mut doc = Automerge::new();
    doc.transact(|tx| tx.put(ROOT, "title", "Live"))
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    host.register("proj", doc);
    assert!(host.live_alias_ticket("look").is_err());
    host.live_read_only_alias("look", "proj");
    let (view, edit) = (host.live_alias_ticket("look")?, host.ticket("proj")?);
    assert_eq!(view.project_id(), "look");

    let mut tasks = Vec::new();
    for (node, ticket) in [(&viewer, &view), (&editor, &edit)] {
        let (node, ticket) = (node.clone(), ticket.clone());
        tasks.push(tokio::spawn(async move { node.live(&ticket).await }));
    }
    let key = |node: &Arc<ShareNode>, id: &'static str, key: &'static str| {
        let node = node.clone();
        move || node.doc(id).is_some_and(|d| get_str(&d, key).is_some())
    };
    eventually("viewer has the doc", key(&viewer, "look", "title")).await;
    eventually("editor has the doc", key(&editor, "proj", "title")).await;

    // The viewer writes anyway (a modified client would): nobody else sees it.
    viewer.with_doc("look", |d| {
        d.transact(|tx| tx.put(ROOT, "graffiti", "x"))
            .map(|_| ())
            .unwrap()
    });
    // An editor's write reaches host and viewer; so does the host's.
    editor.with_doc("proj", |d| {
        d.transact(|tx| tx.put(ROOT, "from_editor", "e"))
            .map(|_| ())
            .unwrap()
    });
    eventually("editor's write on host", key(&host, "proj", "from_editor")).await;
    eventually(
        "editor's write on viewer",
        key(&viewer, "look", "from_editor"),
    )
    .await;
    put(&host, "from_host", "h");
    eventually("host's write on viewer", key(&viewer, "look", "from_host")).await;
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    for (node, id) in [(&host, "proj"), (&editor, "proj")] {
        assert!(get_str(&node.doc(id).unwrap(), "graffiti").is_none());
    }
    // Ephemeral messages still flow from a viewer (its cursor).
    let mut on_host = host.live_messages();
    viewer.live_send("look", b"cursor".to_vec());
    let m =
        tokio::time::timeout(std::time::Duration::from_secs(5), next_remote(&mut on_host)).await?;
    assert_eq!((m.project_id.as_str(), &*m.bytes), ("proj", &b"cursor"[..]));

    for task in tasks {
        task.abort();
    }
    for node in [&host, &viewer, &editor] {
        node.shutdown().await?;
    }
    Ok(())
}

fn put(node: &ShareNode, key: &'static str, value: &'static str) {
    node.with_doc("proj", |d| {
        d.transact(|tx| tx.put(ROOT, key, value))
            .map(|_| ())
            .unwrap();
    })
    .unwrap();
}

/// The next ephemeral message a peer sent, skipping this node's own.
async fn next_remote(
    rx: &mut tokio::sync::broadcast::Receiver<linxiv_p2p::LiveMessage>,
) -> linxiv_p2p::LiveMessage {
    loop {
        let m = rx.recv().await.unwrap();
        if m.is_remote() {
            return m;
        }
    }
}

/// Polls until `cond` holds; a live edit that never lands fails here.
async fn eventually(what: &str, cond: impl Fn() -> bool) {
    for _ in 0..500 {
        if cond() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Live sessions stay open: edits made after the dial reach every peer with
/// no re-join, and guests reach each other through the host.
#[tokio::test(flavor = "multi_thread")]
async fn live_session_streams_edits_between_three_nodes() -> Result<()> {
    use std::sync::Arc;
    let dir = tempfile::tempdir()?;
    let mut nodes = Vec::new();
    for name in ["host", "a", "b"] {
        let identity = DeviceIdentity::load_or_generate(dir.path().join(name))?;
        nodes.push(Arc::new(ShareNode::bind_local(&identity).await?));
    }
    let [host, a, b] = [nodes[0].clone(), nodes[1].clone(), nodes[2].clone()];

    let mut doc = Automerge::new();
    doc.transact(|tx| tx.put(ROOT, "title", "Live"))
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    host.register("proj", doc);
    let ticket = host.ticket("proj")?;

    let mut sessions = Vec::new();
    for guest in [&a, &b] {
        let (guest, ticket) = (guest.clone(), ticket.clone());
        sessions.push(tokio::spawn(async move { guest.live(&ticket).await }));
    }
    let has = |node: &Arc<ShareNode>, key: &'static str| {
        let node = node.clone();
        move || node.doc("proj").is_some_and(|d| get_str(&d, key).is_some())
    };
    eventually("initial doc on a", has(&a, "title")).await;
    eventually("initial doc on b", has(&b, "title")).await;
    assert_eq!(host.live_peers("proj"), 2);
    assert_eq!(a.live_peers("proj"), 1);

    // Each edit lands after the sessions are up, on a different node.
    put(&host, "from_host", "h");
    eventually("host edit on a", has(&a, "from_host")).await;
    put(&a, "from_a", "a");
    eventually("guest edit on host", has(&host, "from_a")).await;
    eventually("guest edit relayed to b", has(&b, "from_a")).await;
    put(&b, "from_b", "b");
    eventually("second guest edit relayed to a", has(&a, "from_b")).await;

    // Ephemeral messages reach every other peer once, through the host, and
    // never come back to the sender as remote.
    let (mut on_host, mut on_a, mut on_b) =
        (host.live_messages(), a.live_messages(), b.live_messages());
    a.live_send("proj", b"cursor@3".to_vec());
    let second = std::time::Duration::from_secs(5);
    for rx in [&mut on_host, &mut on_b] {
        let m = tokio::time::timeout(second, next_remote(rx)).await?;
        assert_eq!(
            (m.project_id.as_str(), &*m.bytes),
            ("proj", &b"cursor@3"[..])
        );
    }
    let own = on_a.recv().await?;
    assert!(!own.is_remote());
    let echo = tokio::time::timeout(std::time::Duration::from_millis(300), on_a.recv()).await;
    assert!(echo.is_err(), "sender got its own message relayed back");

    // The host can end one session on purpose. That peer is told so (not
    // just cut off), is turned away if it dials straight back, and the
    // other peer is untouched.
    let c_identity = DeviceIdentity::load_or_generate(dir.path().join("c"))?;
    let c = Arc::new(ShareNode::bind_local(&c_identity).await?);
    let c_session = tokio::spawn({
        let (c, ticket) = (c.clone(), ticket.clone());
        async move { c.live(&ticket).await }
    });
    let h = host.clone();
    eventually("third guest connected", move || h.live_peers("proj") == 3).await;
    let newest = host
        .live_sessions("proj")
        .into_iter()
        .filter(|s| s.inbound)
        .max_by_key(|s| s.id)
        .unwrap();
    assert!(host.live_kick(newest.id));
    let ended = tokio::time::timeout(std::time::Duration::from_secs(10), c_session).await??;
    assert!(
        matches!(ended, Err(linxiv_p2p::sync::JoinError::Kicked)),
        "{ended:?}"
    );
    assert!(matches!(
        c.live(&ticket).await,
        Err(linxiv_p2p::sync::JoinError::Kicked)
    ));
    assert_eq!(host.live_peers("proj"), 2);
    assert!(!host.live_kick(newest.id), "already gone");
    // A node cannot kick its own outbound session.
    let outbound = a.live_sessions("proj");
    assert!(outbound.len() == 1 && !outbound[0].inbound && !a.live_kick(outbound[0].id));
    c.shutdown().await?;

    // Hanging up is dropping the future; the host notices.
    sessions[1].abort();
    let h = host.clone();
    eventually("host sees b leave", move || h.live_peers("proj") == 1).await;

    // Unregistering ends the remaining session from the host side.
    assert!(host.unregister("proj"));
    let res = tokio::time::timeout(std::time::Duration::from_secs(10), &mut sessions[0]).await;
    assert!(res.expect("session ends").expect("no panic").is_err());
    assert_eq!(a.live_peers("proj"), 0);

    // A project the host no longer serves is a typed refusal.
    let err = a.live(&ticket).await.unwrap_err();
    assert!(matches!(err, linxiv_p2p::sync::JoinError::Refused), "{err}");

    for node in [&host, &a, &b] {
        node.shutdown().await?;
    }
    Ok(())
}
