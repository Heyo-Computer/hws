//! Tells every host about an admitted deletion over NATS JetStream.
//!
//! The durable tombstone is the deletion; a message only says which one to
//! look at, so losing a message delays a deletion and never loses it. One
//! stream, `<PREFIX>_DELETIONS`, on the subject `<prefix>.deletions`. It fans
//! out like the wake bus, because every host has a part: each has its own
//! durable consumer, acknowledges once its part is done, and has the message
//! again after a delay when it is not.
//!
//! Without `APP_LB_NATS_URL`, or while this host is not receiving, its worker
//! scans for work instead (see `admin_tombstones`).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_nats::jetstream::consumer::pull::Config as PullConfig;
use async_nats::jetstream::consumer::{AckPolicy, DeliverPolicy, PullConsumer};
use async_nats::jetstream::{self, AckKind};
use futures::StreamExt as _;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::wake_bus::{Settings, durable_name};

const RETRY: Duration = Duration::from_secs(10);
/// How long a publisher keeps trying. By then every host has scanned anyway.
const PUBLISH_FOR: Duration = Duration::from_secs(10 * 60);
/// A message unanswered for this long, because its host stopped, is sent again.
const ACK_WAIT: Duration = Duration::from_secs(5 * 60);
/// Messages handed over but not yet looked at by the worker.
const HANDOVER: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Workspace,
    Image,
    Deployment,
}

/// Which tombstone to look at. Everything else is in its record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    pub kind: Kind,
    pub id: String,
    pub operation_id: String,
}

impl Notice {
    /// The same for a retried request, so its repeat is dropped at publish.
    /// The operation is the caller's text and headers are not, hence the hash.
    fn msg_id(&self) -> String {
        use sha2::{Digest, Sha256};
        format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(self).expect("a notice serializes"))
        )
    }
}

/// A notice, and the means to answer the queue.
pub struct Delivery {
    pub notice: Notice,
    /// How many times it has been delivered to this host, from 1.
    pub attempt: u32,
    receipt: Receipt,
}

enum Receipt {
    Nats(Box<jetstream::Message>),
    #[cfg(test)]
    Test(mpsc::UnboundedSender<Option<Duration>>),
}

impl Delivery {
    #[cfg(test)]
    pub fn for_test(
        notice: Notice,
        attempt: u32,
    ) -> (Self, mpsc::UnboundedReceiver<Option<Duration>>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Self {
                notice,
                attempt,
                receipt: Receipt::Test(tx),
            },
            rx,
        )
    }

    pub async fn done(self) {
        self.answer(None).await;
    }

    pub async fn again_in(self, delay: Duration) {
        self.answer(Some(delay)).await;
    }

    async fn answer(self, again_in: Option<Duration>) {
        match self.receipt {
            Receipt::Nats(message) => {
                let kind = again_in.map_or(AckKind::Ack, |delay| AckKind::Nak(Some(delay)));
                if let Err(error) = message.ack_with(kind).await {
                    tracing::debug!(%error, "deletion answer not sent; it will be delivered again");
                }
            }
            #[cfg(test)]
            Receipt::Test(tx) => {
                let _ = tx.send(again_in);
            }
        }
    }
}

/// `default()` has no servers: publishing does nothing and nothing arrives.
#[derive(Default)]
pub struct DeletionBus {
    settings: Option<Settings>,
    host: String,
    js: OnceLock<jetstream::Context>,
    listening: AtomicBool,
}

impl DeletionBus {
    pub fn new(settings: Option<Settings>, host: Option<String>) -> Self {
        Self {
            settings,
            host: host.unwrap_or_else(|| "local".into()),
            ..Self::default()
        }
    }

    /// Whether this host is receiving deletions now.
    pub fn listening(&self) -> bool {
        self.listening.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    pub fn set_listening(&self, listening: bool) {
        self.listening.store(listening, Ordering::Relaxed);
    }

    /// Tell every host, without making the caller wait. Tries again while the
    /// servers are away.
    pub fn publish(self: &Arc<Self>, notice: Notice) {
        if self.settings.is_none() {
            return;
        }
        let bus = self.clone();
        tokio::spawn(async move {
            let deadline = tokio::time::Instant::now() + PUBLISH_FOR;
            loop {
                match bus.publish_once(&notice).await {
                    Ok(()) => return,
                    Err(error) if tokio::time::Instant::now() >= deadline => {
                        tracing::warn!(?notice, %error, "deletion not announced; each host finds it when it next scans");
                        return;
                    }
                    Err(error) => tracing::debug!(?notice, %error, "deletion not announced yet"),
                }
                tokio::time::sleep(RETRY).await;
            }
        });
    }

    async fn publish_once(&self, notice: &Notice) -> Result<(), String> {
        let (Some(settings), Some(js)) = (&self.settings, self.js.get()) else {
            return Err("not connected to NATS yet".into());
        };
        let body = serde_json::to_vec(notice).map_err(|e| e.to_string())?;
        let mut headers = async_nats::HeaderMap::new();
        headers.insert("Nats-Msg-Id", notice.msg_id().as_str());
        js.publish_with_headers(settings.subject("deletions"), headers, body.into())
            .await
            .map_err(|e| format!("publish: {e}"))?
            .await
            .map_err(|e| format!("publish ack: {e}"))?;
        Ok(())
    }

    /// Receive on this runtime until the receiver is dropped. With no servers
    /// configured the channel simply closes.
    pub fn deliveries(self: &Arc<Self>) -> mpsc::Receiver<Delivery> {
        let (tx, rx) = mpsc::channel(HANDOVER);
        if self.settings.is_some() {
            let bus = self.clone();
            tokio::spawn(async move {
                while !tx.is_closed() {
                    let ended = bus.receive(&tx).await;
                    bus.listening.store(false, Ordering::Relaxed);
                    if let Err(error) = ended {
                        tracing::warn!(%error, "deletion queue unavailable; scanning for deletions until it is back");
                    }
                    tokio::time::sleep(RETRY).await;
                }
            });
        }
        rx
    }

    async fn receive(&self, tx: &mpsc::Sender<Delivery>) -> Result<(), String> {
        let consumer = self.consumer().await?;
        let mut messages = consumer.messages().await.map_err(|e| e.to_string())?;
        self.listening.store(true, Ordering::Relaxed);
        tracing::info!("deletion queue connected");
        while let Some(message) = messages.next().await {
            let message = message.map_err(|e| e.to_string())?;
            let attempt = message
                .info()
                .map_or(1, |i| u32::try_from(i.delivered).unwrap_or(1).max(1));
            match serde_json::from_slice(&message.payload) {
                Ok(notice) => {
                    let delivery = Delivery {
                        notice,
                        attempt,
                        receipt: Receipt::Nats(Box::new(message)),
                    };
                    if tx.send(delivery).await.is_err() {
                        return Ok(());
                    }
                }
                // Delivering it again would never make it parse, and the
                // record it stood for is found by the next scan.
                Err(error) => {
                    tracing::warn!(%error, "dropping a deletion message that does not parse");
                    let _ = message.ack().await;
                }
            }
        }
        Err("the consumer ended".into())
    }

    /// This host's durable consumer. It starts with what is published next: a
    /// worker scans when it starts, which covers everything before.
    async fn consumer(&self) -> Result<PullConsumer, String> {
        let settings = self.settings.as_ref().ok_or("NATS is not configured")?;
        let js = match self.js.get() {
            Some(js) => js,
            None => {
                let js = settings.connect("app-lb-deletions").await?;
                self.js.get_or_init(|| js)
            }
        };
        let name = settings.stream_name("DELETIONS");
        settings
            .fan_out_stream(js, &name, &settings.subject("deletions"))
            .await?;
        let durable = durable_name("app-lb-deletions", &self.host);
        js.get_stream(&name)
            .await
            .map_err(|e| format!("stream {name}: {e}"))?
            .get_or_create_consumer(
                &durable,
                PullConfig {
                    durable_name: Some(durable.clone()),
                    deliver_policy: DeliverPolicy::New,
                    ack_policy: AckPolicy::Explicit,
                    ack_wait: ACK_WAIT,
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| format!("consumer {durable}: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn notice(id: &str, operation_id: &str) -> Notice {
        Notice {
            kind: Kind::Image,
            id: id.into(),
            operation_id: operation_id.into(),
        }
    }

    #[test]
    fn a_retried_request_repeats_its_message_id_and_another_operation_does_not() {
        assert_eq!(notice("im-1", "op").msg_id(), notice("im-1", "op").msg_id());
        assert_ne!(
            notice("im-1", "op").msg_id(),
            notice("im-1", "op-2").msg_id()
        );
        assert_ne!(notice("im-1", "op").msg_id(), notice("im-2", "op").msg_id());
        let odd = notice("im-1", "a\r\nb").msg_id();
        assert!(odd.bytes().all(|b| b.is_ascii_hexdigit()), "{odd}");
    }

    /// Against a real NATS with JetStream, when `APP_LB_TEST_NATS_URL` names
    /// one (e.g. `docker run --rm -p 4222:4222 nats:2 -js`); skipped otherwise.
    #[tokio::test]
    async fn every_host_gets_a_deletion_once_and_again_until_it_is_done() {
        let Some(settings) = crate::wake_bus::test_settings("del") else {
            eprintln!("APP_LB_TEST_NATS_URL unset; skipping");
            return;
        };
        let bus =
            |host: &str| Arc::new(DeletionBus::new(Some(settings.clone()), Some(host.into())));
        let (a, b) = (bus("a"), bus("b"));
        let (mut at_a, mut at_b) = (a.deliveries(), b.deliveries());
        for _ in 0..100 {
            if a.listening() && b.listening() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(a.listening() && b.listening());

        // Twice, as a caller retrying its request would.
        a.publish(notice("im-1", "op"));
        a.publish(notice("im-1", "op"));
        let wait = Duration::from_secs(10);
        let first = tokio::time::timeout(wait, at_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((&first.notice, first.attempt), (&notice("im-1", "op"), 1));
        tokio::time::timeout(wait, at_b.recv())
            .await
            .unwrap()
            .unwrap()
            .done()
            .await;

        // Not finished on one host: that host alone has it again.
        first.again_in(Duration::from_millis(200)).await;
        let second = tokio::time::timeout(wait, at_a.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((&second.notice, second.attempt), (&notice("im-1", "op"), 2));
        second.done().await;
        let quiet = Duration::from_secs(1);
        assert!(
            tokio::time::timeout(quiet, at_a.recv()).await.is_err(),
            "done, and the repeat was dropped"
        );
        assert!(
            tokio::time::timeout(quiet, at_b.recv()).await.is_err(),
            "the other host was already done"
        );

        a.js.get()
            .unwrap()
            .delete_stream(settings.stream_name("DELETIONS"))
            .await
            .unwrap();
    }

    /// The servers going away must show: a worker that went on trusting the
    /// queue would leave deletions to the slow scan.
    #[tokio::test]
    async fn losing_the_servers_shows_and_a_deletion_admitted_meanwhile_arrives_after() {
        let Some(settings) = crate::wake_bus::test_settings("cut") else {
            eprintln!("APP_LB_TEST_NATS_URL unset; skipping");
            return;
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (upstream, through) =
            settings.through(format!("nats://{}", listener.local_addr().unwrap()));
        let (up, reachable) = tokio::sync::watch::channel(true);
        tokio::spawn(async move {
            loop {
                let (mut near, _) = listener.accept().await.unwrap();
                let (upstream, mut reachable) = (upstream.clone(), reachable.clone());
                tokio::spawn(async move {
                    if !*reachable.borrow() {
                        return;
                    }
                    let mut far = tokio::net::TcpStream::connect(upstream).await.unwrap();
                    tokio::select! {
                        _ = tokio::io::copy_bidirectional(&mut near, &mut far) => {}
                        _ = reachable.wait_for(|up| !up) => {}
                    }
                });
            }
        });
        let bus = Arc::new(DeletionBus::new(Some(through), None));
        let mut deliveries = bus.deliveries();
        let until = |listening: bool| {
            let bus = bus.clone();
            async move {
                for _ in 0..900 {
                    if bus.listening() == listening {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                panic!("never became listening={listening}");
            }
        };
        until(true).await;
        up.send(false).unwrap();
        until(false).await;
        bus.publish(notice("im-1", "op"));
        up.send(true).unwrap();
        let got = tokio::time::timeout(Duration::from_secs(60), deliveries.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got.notice, notice("im-1", "op"));
        assert!(bus.listening());
        got.done().await;
        bus.js
            .get()
            .unwrap()
            .delete_stream(settings.stream_name("DELETIONS"))
            .await
            .unwrap();
    }
}
