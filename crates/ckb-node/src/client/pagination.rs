//! Pages through a node's list query, stopping one the node never ends.

use std::marker::PhantomData;

use ckb_jsonrpc_types::JsonBytes;
use ckb_sdk::rpc::ckb_indexer::Pagination;

use crate::error::NodeManagerError;

/// The most pages one query fetches. Every page ends with a cursor for the
/// next, and only the node decides when there is no next, so a node that never
/// does would keep the wallet asking forever, its result growing until memory
/// runs out. At 100 items a page, a query gets 100,000 items, far more than
/// one account has.
const MAX_PAGES: usize = 1_000;

/// Fetches the pages of one query in turn, passing each page's cursor into the
/// next fetch. It refuses to fetch another when the node seems never to end
/// the query: past [`MAX_PAGES`], or when the node handed back the cursor it
/// gave before, which would only fetch the same page again. The caller decides
/// when it has had the last page.
pub(crate) struct Pager<T, F> {
    fetch: F,
    pages: usize,
    /// The cursor the latest page ended with, which the next fetch sends.
    cursor: Option<JsonBytes>,
    /// The cursor the latest fetch sent.
    sent: Option<JsonBytes>,
    _items: PhantomData<T>,
}

impl<T, F> Pager<T, F>
where
    F: FnMut(Option<JsonBytes>) -> Result<Pagination<T>, NodeManagerError>,
{
    /// `fetch` asks the node for the page after a cursor, or for the first page
    /// when given none.
    pub(crate) fn new(fetch: F) -> Self {
        Self {
            fetch,
            pages: 0,
            cursor: None,
            sent: None,
            _items: PhantomData,
        }
    }

    /// Fetches the next page. The checks run here, when another page is asked
    /// for, so the page that ends a query is never refused.
    pub(crate) fn next_page(&mut self) -> Result<Pagination<T>, NodeManagerError> {
        if self.pages >= MAX_PAGES {
            return Err(NodeManagerError::RpcError(format!(
                "The node kept sending pages past {MAX_PAGES} for one query. Stopping, \
                 in case it would never end."
            )));
        }
        if self.pages > 0 && self.cursor == self.sent {
            return Err(NodeManagerError::RpcError(
                "The node sent the same page cursor twice, which would only fetch the same \
                 page again. Stopping."
                    .to_string(),
            ));
        }
        let page = (self.fetch)(self.cursor.clone())?;
        self.pages += 1;
        self.sent = self.cursor.replace(page.last_cursor.clone());
        Ok(page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cursor(n: usize) -> JsonBytes {
        JsonBytes::from_vec(n.to_le_bytes().to_vec())
    }

    fn page(last_cursor: JsonBytes) -> Result<Pagination<()>, NodeManagerError> {
        Ok(Pagination {
            objects: vec![()],
            last_cursor,
        })
    }

    #[test]
    fn pager_sends_each_page_cursor_with_the_next_fetch() {
        let mut sent = Vec::new();
        let mut pager = Pager::new(|after| {
            sent.push(after);
            page(cursor(sent.len()))
        });
        for _ in 0..3 {
            pager.next_page().unwrap();
        }
        assert_eq!(sent, [None, Some(cursor(1)), Some(cursor(2))]);
    }

    #[test]
    fn pager_stops_a_query_the_node_never_ends() {
        // The second page repeats the first's cursor, so a third would be the
        // same page again.
        let mut stuck = Pager::new(|_| page(cursor(1)));
        stuck.next_page().unwrap();
        stuck.next_page().unwrap();
        assert!(stuck.next_page().is_err());

        let mut n = 0;
        let mut endless = Pager::new(|_| {
            n += 1;
            page(cursor(n))
        });
        for _ in 0..MAX_PAGES {
            endless.next_page().unwrap();
        }
        assert!(endless.next_page().is_err());
    }
}
