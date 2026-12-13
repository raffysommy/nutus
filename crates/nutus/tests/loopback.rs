// SPDX-License-Identifier: GPL-3.0-or-later
//! A hybrid KK session and a Ping/Pong exchange over the loopback transport.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bytes::Bytes;
use nutus::transport::{Transport, TransportError, TransportKind, loopback};
use nutus_core::hybrid::session::{SessionInitiator, SessionResponder};
use nutus_core::hybrid::{StaticIdentity, oneway};
use nutus_core::msg::{Envelope, Message, PROTOCOL_VERSION, decode_envelope, encode_envelope};

fn ping(id: u8) -> Vec<u8> {
    encode_envelope(&Envelope {
        v: PROTOCOL_VERSION,
        id: vec![id; 16],
        ts: 1,
        msg: Message::Ping,
    })
    .unwrap()
}

#[tokio::test]
async fn session_ping_pong() {
    let laptop = StaticIdentity::generate().unwrap();
    let phone = StaticIdentity::generate().unwrap();
    let (laptop_end, phone_end) = loopback::pair();
    let (laptop_keys, phone_keys) = (laptop.peer_keys(), phone.peer_keys());

    let phone_task = tokio::spawn(async move {
        let s1 = phone_end.recv().await.unwrap();
        assert_eq!(s1.via, TransportKind::Loopback);
        let (s2, mut session) = SessionResponder::accept(&phone, &laptop_keys, &s1.frame).unwrap();
        phone_end.send(Bytes::from(s2)).await.unwrap();
        for _ in 0..3 {
            let req = phone_end.recv().await.unwrap();
            let env = decode_envelope(&session.decrypt(&req.frame).unwrap()).unwrap();
            assert_eq!(env.msg, Message::Ping);
            let pong = Envelope {
                msg: Message::Pong,
                ..env
            };
            let f = session.encrypt(&encode_envelope(&pong).unwrap()).unwrap();
            phone_end.send(Bytes::from(f)).await.unwrap();
        }
    });

    let (init, s1) = SessionInitiator::start(&laptop, &phone_keys).unwrap();
    laptop_end.send(Bytes::from(s1)).await.unwrap();
    let s2 = laptop_end.recv().await.unwrap();
    let mut session = init.finish(&s2.frame).unwrap();
    for i in 0..3 {
        laptop_end
            .send(Bytes::from(session.encrypt(&ping(i)).unwrap()))
            .await
            .unwrap();
        let resp = laptop_end.recv().await.unwrap();
        let env = decode_envelope(&session.decrypt(&resp.frame).unwrap()).unwrap();
        assert_eq!(env.msg, Message::Pong);
        assert_eq!(env.id, vec![i; 16], "response echoes the request id");
    }
    phone_task.await.unwrap();
}

#[tokio::test]
async fn oneway_over_loopback() {
    let laptop = StaticIdentity::generate().unwrap();
    let phone = StaticIdentity::generate().unwrap();
    let (a, b) = loopback::pair();
    a.send(Bytes::from(
        oneway::seal(&laptop, &phone.peer_keys(), &ping(7)).unwrap(),
    ))
    .await
    .unwrap();
    let got = b.recv().await.unwrap();
    let payload = oneway::open(&phone, laptop.x25519_public(), &got.frame).unwrap();
    assert_eq!(decode_envelope(&payload).unwrap().id, vec![7; 16]);
}

#[tokio::test]
async fn unavailable_and_closed() {
    let (a, b) = loopback::pair();
    assert!(a.available());
    a.set_available(false);
    assert!(!b.available());
    assert!(matches!(
        a.send(Bytes::from_static(b"x")).await,
        Err(TransportError::Unavailable)
    ));
    a.set_available(true);
    drop(b);
    assert!(matches!(
        a.send(Bytes::from_static(b"x")).await,
        Err(TransportError::Closed)
    ));
    assert!(matches!(a.recv().await, Err(TransportError::Closed)));
}
