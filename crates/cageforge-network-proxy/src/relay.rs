// SPDX-License-Identifier: Apache-2.0

//! Bounded bidirectional byte relay.

use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use cageforge_policy_compose::NetworkMeter;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Notify;

use crate::GatewayError;

const BUFFER_BYTES: usize = 16 * 1024;

/// Both halves of one HTTP exchange or tunnel share the same relay limit.
/// All exchanges in the same session also spend from its network meter.
pub(crate) struct TransferBudget {
    limit: Option<NonZeroU64>,
    transferred: AtomicU64,
    meter: Option<NetworkMeter>,
}

impl TransferBudget {
    pub(crate) fn new(limit: Option<NonZeroU64>, meter: Option<NetworkMeter>) -> Arc<Self> {
        Arc::new(Self {
            limit,
            transferred: AtomicU64::new(0),
            meter,
        })
    }

    pub(crate) fn add(&self, amount: u64) -> Result<(), GatewayError> {
        // Rejection ends this exchange. Check its own limit before charging
        // the session so a failed local admission cannot drain other relays.
        if let Some(limit) = self.limit {
            let mut used = self.transferred.load(Ordering::Relaxed);
            loop {
                if amount > limit.get() - used {
                    return Err(GatewayError::RelayByteLimitExceeded { limit: limit.get() });
                }
                match self.transferred.compare_exchange_weak(
                    used,
                    used + amount,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(actual) => used = actual,
                }
            }
        }
        if let Some(meter) = &self.meter {
            meter
                .try_charge(amount)
                .map_err(|limit| GatewayError::SessionByteLimitExceeded { limit: limit.get() })?;
        }
        Ok(())
    }
}

pub(crate) async fn copy_bidirectional<A, B>(
    left: A,
    right: B,
    idle_timeout: Duration,
    budget: Arc<TransferBudget>,
) -> Result<(), GatewayError>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (left_read, left_write) = tokio::io::split(left);
    let (right_read, right_write) = tokio::io::split(right);
    let activity = Arc::new(Notify::new());
    let idle_activity = Arc::clone(&activity);
    let transfers = async {
        tokio::try_join!(
            copy_direction(
                left_read,
                right_write,
                Arc::clone(&activity),
                Arc::clone(&budget)
            ),
            copy_direction(right_read, left_write, activity, budget)
        )?;
        Ok(())
    };
    tokio::select! {
        result = transfers => result,
        () = wait_until_idle(idle_activity, idle_timeout) => Err(GatewayError::RelayTimedOut),
    }
}

async fn copy_direction<R, W>(
    mut reader: R,
    mut writer: W,
    activity: Arc<Notify>,
    budget: Arc<TransferBudget>,
) -> Result<(), GatewayError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; BUFFER_BYTES];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            writer.shutdown().await?;
            return Ok(());
        }
        budget.add(read as u64)?;
        writer.write_all(&buffer[..read]).await?;
        activity.notify_one();
    }
}

async fn wait_until_idle(activity: Arc<Notify>, idle_timeout: Duration) {
    loop {
        if tokio::time::timeout(idle_timeout, activity.notified())
            .await
            .is_err()
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::sync::Arc;
    use std::time::Duration;

    use cageforge_policy::NetworkLimits;
    use cageforge_policy_compose::SessionBudget;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;

    use super::{TransferBudget, copy_bidirectional, copy_direction};
    use crate::GatewayError;

    #[tokio::test]
    async fn only_admitted_chunks_count_even_if_the_destination_disconnects() {
        let session = SessionBudget::new(NetworkLimits::UNLIMITED);
        let meter = session.meter();
        let small = TransferBudget::new(NonZeroU64::new(2), Some(meter.clone()));
        assert!(matches!(
            small.add(3),
            Err(GatewayError::RelayByteLimitExceeded { limit: 2 })
        ));
        assert_eq!(meter.transferred_bytes(), 0);

        let admitted = TransferBudget::new(NonZeroU64::new(3), Some(meter.clone()));
        let (writer, peer) = tokio::io::duplex(8);
        drop(peer);
        let result = copy_direction(&b"abc"[..], writer, Arc::new(Notify::new()), admitted).await;
        assert!(matches!(result, Err(GatewayError::Io { .. })));
        assert_eq!(meter.transferred_bytes(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn activity_resets_the_deadline_from_the_exact_transfer_time() {
        let idle_timeout = Duration::from_secs(10);
        let (mut client, relay_client) = tokio::io::duplex(64);
        let (relay_server, mut server) = tokio::io::duplex(64);
        let relay = tokio::spawn(copy_bidirectional(
            relay_client,
            relay_server,
            idle_timeout,
            TransferBudget::new(None, None),
        ));

        tokio::task::yield_now().await;
        client.write_all(b"x").await.expect("client write");
        let mut transferred = [0; 1];
        server
            .read_exact(&mut transferred)
            .await
            .expect("server read");
        assert_eq!(transferred, *b"x");

        tokio::time::advance(idle_timeout - Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !relay.is_finished(),
            "relay timed out before one idle period"
        );

        tokio::time::advance(Duration::from_millis(2)).await;
        tokio::task::yield_now().await;
        assert!(
            relay.is_finished(),
            "relay remained alive beyond one idle period after activity"
        );
        assert!(matches!(
            relay.await.expect("relay task"),
            Err(GatewayError::RelayTimedOut)
        ));
    }
}
