//! Cursor pagination for UTXO and transaction-output listings.

use super::ApiError;
use super::dto::{TxOutputPage, UtxoPage, WalletOutputEntry};
use helm_core::OutputId;
use serde::Deserialize;

const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1_000;

/// Query parameters for `GET /addresses/{address}/utxos`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UtxoQuery {
    pub limit: Option<usize>,
    pub cursor: Option<String>,
    pub min_amount: Option<u64>,
}

/// Query parameters for `GET /transactions/{hash}/outputs`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputsQuery {
    pub limit: Option<usize>,
    pub cursor: Option<String>,
}

/// Query parameters for `GET /fees`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeesQuery {
    pub tx_vsize: Option<u64>,
}

fn effective_limit(limit: Option<usize>) -> Result<usize, ApiError> {
    match limit.unwrap_or(DEFAULT_LIMIT) {
        0 => Err(ApiError::InvalidRequest(
            "limit must be greater than 0".into(),
        )),
        limit => Ok(limit.min(MAX_LIMIT)),
    }
}

fn parse_utxo_cursor(cursor: &str) -> Result<OutputId, ApiError> {
    let (hash, index) = cursor
        .split_once(':')
        .ok_or_else(|| ApiError::InvalidRequest("malformed cursor".into()))?;
    let hash = const_hex::decode_to_array(hash.trim_start_matches("0x"))
        .map_err(|_| ApiError::InvalidRequest("malformed cursor".into()))?;
    let index = index
        .parse::<u8>()
        .map_err(|_| ApiError::InvalidRequest("malformed cursor".into()))?;
    Ok(OutputId::new(hash, index))
}

fn utxo_cursor(id: OutputId) -> String {
    format!("{}:{}", const_hex::encode(id.tx_hash), id.index)
}

/// Paginate address UTXOs sorted by [`OutputId`].
pub fn paginate_utxos(
    mut items: Vec<WalletOutputEntry>,
    query: &UtxoQuery,
) -> Result<UtxoPage, ApiError> {
    let limit = effective_limit(query.limit)?;
    items.sort_by_key(|entry| entry.id);

    let start = match query.cursor.as_deref() {
        Some(cursor) => {
            let cursor = parse_utxo_cursor(cursor)?;
            items
                .iter()
                .position(|entry| entry.id > cursor)
                .unwrap_or(items.len())
        }
        None => 0,
    };
    items.drain(..start);

    let next_cursor = if items.len() > limit {
        let next = utxo_cursor(items[limit - 1].id);
        items.truncate(limit);
        Some(next)
    } else {
        None
    };

    Ok(UtxoPage { items, next_cursor })
}

/// Paginate transaction outputs by output index.
pub fn paginate_outputs(
    mut items: Vec<WalletOutputEntry>,
    query: &OutputsQuery,
) -> Result<TxOutputPage, ApiError> {
    let limit = effective_limit(query.limit)?;
    items.sort_by_key(|entry| entry.id.index);

    let start = match query.cursor.as_deref() {
        Some(cursor) => {
            let cursor = cursor
                .parse::<u8>()
                .map_err(|_| ApiError::InvalidRequest("malformed cursor".into()))?;
            items
                .iter()
                .position(|entry| entry.id.index > cursor)
                .unwrap_or(items.len())
        }
        None => 0,
    };
    items.drain(..start);

    let next_cursor = if items.len() > limit {
        let next = items[limit - 1].id.index.to_string();
        items.truncate(limit);
        Some(next)
    } else {
        None
    };

    Ok(TxOutputPage { items, next_cursor })
}

#[cfg(test)]
mod tests {
    use super::*;
    use helm_core::{Output, Version};

    fn entry(tx: u8, index: u8) -> WalletOutputEntry {
        WalletOutputEntry {
            id: OutputId::new([tx; 32], index),
            output: Output::to_address(Version::ONE, 1, &[0; 32], &[0; 32]),
            spent_in_mempool: false,
            pending: false,
        }
    }

    #[test]
    fn utxo_pages_by_cursor() {
        let items = vec![entry(1, 0), entry(2, 0)];
        let first = paginate_utxos(
            items,
            &UtxoQuery {
                limit: Some(1),
                cursor: None,
                min_amount: None,
            },
        )
        .unwrap();
        assert_eq!(first.items.len(), 1);
        let cursor = first.next_cursor.expect("next cursor");

        let second = paginate_utxos(
            vec![entry(1, 0), entry(2, 0)],
            &UtxoQuery {
                limit: Some(1),
                cursor: Some(cursor),
                min_amount: None,
            },
        )
        .unwrap();
        assert_eq!(second.items.len(), 1);
        assert_eq!(second.items[0].id, OutputId::new([2; 32], 0));
        assert!(second.next_cursor.is_none());
    }

    #[test]
    fn malformed_and_zero_limits_are_rejected() {
        let query = UtxoQuery {
            limit: Some(1),
            cursor: Some("not-a-cursor".into()),
            min_amount: None,
        };
        assert!(matches!(
            paginate_utxos(vec![entry(1, 0)], &query),
            Err(ApiError::InvalidRequest(_))
        ));

        let zero = UtxoQuery {
            limit: Some(0),
            cursor: None,
            min_amount: None,
        };
        assert!(matches!(
            paginate_utxos(vec![entry(1, 0)], &zero),
            Err(ApiError::InvalidRequest(_))
        ));
    }

    #[test]
    fn output_pages_by_index() {
        let items = vec![entry(1, 0), entry(1, 1), entry(1, 2)];
        let first = paginate_outputs(
            items.clone(),
            &OutputsQuery {
                limit: Some(2),
                cursor: None,
            },
        )
        .unwrap();
        assert_eq!(first.items.len(), 2);
        assert_eq!(first.next_cursor.as_deref(), Some("1"));

        let second = paginate_outputs(
            items,
            &OutputsQuery {
                limit: Some(2),
                cursor: first.next_cursor,
            },
        )
        .unwrap();
        assert_eq!(second.items.len(), 1);
        assert_eq!(second.items[0].id.index, 2);
    }
}
