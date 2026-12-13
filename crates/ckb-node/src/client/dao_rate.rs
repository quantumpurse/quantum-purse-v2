//! Refuses a node's header whose Nervos DAO accumulated rate is zero, before
//! ckb-sdk can divide by it.

use ckb_sdk::traits::HeaderDepResolver;
use ckb_types::{core::HeaderView, packed::Byte32};

/// Refuses a header whose Nervos DAO accumulated rate is zero.
///
/// ckb-sdk divides by a deposit header's rate to work out a DAO withdrawal,
/// and panics on zero. A real chain's rate starts at 10^16 and only grows, so
/// a zero comes only from a node that lies or is broken.
pub(crate) fn check_accumulated_rate(header: &HeaderView) -> Result<(), String> {
    if qpv2_core::utilities::accumulated_rate(header) == 0 {
        return Err(format!(
            "The node returned the header of block {} with a DAO accumulated rate of \
             zero, which no real block has. Refusing to use it.",
            header.number()
        ));
    }
    Ok(())
}

/// A backend's header resolver that passes every header through
/// [`check_accumulated_rate`], so a zero rate is an error before ckb-sdk can
/// divide by it.
pub(super) struct RateCheckedHeaderDepResolver(pub(super) Box<dyn HeaderDepResolver>);

// The trait's blocking lookups run these async ones, so they are checked too.
#[async_trait::async_trait]
impl HeaderDepResolver for RateCheckedHeaderDepResolver {
    async fn resolve_by_tx_async(
        &self,
        tx_hash: &Byte32,
    ) -> Result<Option<HeaderView>, anyhow::Error> {
        let header = self.0.resolve_by_tx_async(tx_hash).await?;
        if let Some(header) = &header {
            check_accumulated_rate(header).map_err(anyhow::Error::msg)?;
        }
        Ok(header)
    }

    async fn resolve_by_number_async(
        &self,
        number: u64,
    ) -> Result<Option<HeaderView>, anyhow::Error> {
        let header = self.0.resolve_by_number_async(number).await?;
        if let Some(header) = &header {
            check_accumulated_rate(header).map_err(anyhow::Error::msg)?;
        }
        Ok(header)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ckb_types::{
        core::{EpochNumberWithFraction, HeaderBuilder},
        prelude::*,
    };
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    /// A resolver that answers every lookup with one header.
    struct OneHeader(HeaderView);

    #[async_trait::async_trait]
    impl HeaderDepResolver for OneHeader {
        async fn resolve_by_tx_async(
            &self,
            _: &Byte32,
        ) -> Result<Option<HeaderView>, anyhow::Error> {
            Ok(Some(self.0.clone()))
        }

        async fn resolve_by_number_async(
            &self,
            _: u64,
        ) -> Result<Option<HeaderView>, anyhow::Error> {
            Ok(Some(self.0.clone()))
        }
    }

    fn checked_resolver(rate: u64) -> RateCheckedHeaderDepResolver {
        let mut dao = [0u8; 32];
        dao[8..16].copy_from_slice(&rate.to_le_bytes());
        let header = HeaderBuilder::default()
            .number(7u64)
            .epoch(EpochNumberWithFraction::new(1, 0, 1).full_value())
            .dao(dao.pack())
            .build();
        RateCheckedHeaderDepResolver(Box::new(OneHeader(header)))
    }

    /// Runs a future that never waits, as the stub's lookups don't.
    fn ready<T>(future: impl Future<Output = T>) -> T {
        match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("The stub resolver never waits."),
        }
    }

    #[test]
    fn header_resolver_refuses_a_zero_dao_rate() {
        let zero = checked_resolver(0);
        let error = ready(zero.resolve_by_number_async(7)).unwrap_err();
        assert!(error.to_string().contains("rate of zero"), "{error}");
        assert!(ready(zero.resolve_by_tx_async(&Byte32::default())).is_err());

        // Mainnet's genesis rate.
        let real = checked_resolver(10_000_000_000_000_000);
        assert!(ready(real.resolve_by_number_async(7)).unwrap().is_some());
        assert!(ready(real.resolve_by_tx_async(&Byte32::default()))
            .unwrap()
            .is_some());
    }
}
