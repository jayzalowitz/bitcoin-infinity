//! Client for querying nearcore's JSON-RPC endpoint.
//!
//! This translates Bitcoin RPC queries into NEAR RPC calls and converts
//! the responses back into Bitcoin-compatible formats.

use crate::tx_translator::YOCTO_PER_SATOSHI;
use reqwest::Client;
use serde_json::json;

pub struct NearClient {
    client: Client,
    near_rpc_url: String,
}

impl NearClient {
    pub fn new(near_rpc_url: String) -> Self {
        NearClient {
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .expect("Client builder with timeout is infallible"),
            near_rpc_url,
        }
    }

    /// Generic NEAR RPC call helper (public for direct passthrough)
    pub async fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "btcrpc",
            "method": method,
            "params": params
        });

        let resp = self
            .client
            .post(&self.near_rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("NEAR RPC request failed: {}", e))?;

        if !resp.status().is_success() {
            return Err(format!(
                "NEAR RPC HTTP error: {} {}",
                resp.status().as_u16(),
                resp.status().canonical_reason().unwrap_or("")
            ));
        }

        let json: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| format!("Failed to parse NEAR RPC response: {}", e))?;

        if let Some(err) = json.get("error") {
            return Err(format!("NEAR RPC error: {}", err));
        }

        json.get("result")
            .cloned()
            .ok_or_else(|| "Missing 'result' in NEAR RPC response".to_string())
    }

    /// Query an account's state (balance, nonce, etc.)
    /// SECURITY: previously fail-open to zero on malformed replies.
    /// Now returns error on missing/invalid fields.
    pub async fn view_account(&self, account_id: &str) -> Result<AccountView, String> {
        let result = self
            .call(
                "query",
                json!({
                    "request_type": "view_account",
                    "finality": "final",
                    "account_id": account_id
                }),
            )
            .await?;

        let amount = result
            .get("amount")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Missing 'amount' in view_account response".to_string())?
            .to_string();
        let locked = result
            .get("locked")
            .and_then(|v| v.as_str())
            .unwrap_or("0")
            .to_string();
        let block_height = result
            .get("block_height")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let block_hash = result
            .get("block_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        Ok(AccountView {
            amount,
            locked,
            block_height,
            block_hash,
        })
    }

    /// Get the latest block status
    /// SECURITY: previously fail-open to zero on malformed replies.
    pub async fn status(&self) -> Result<NodeStatus, String> {
        let result = self.call("status", json!([])).await?;
        let sync_info = result.get("sync_info").unwrap_or(&result);

        let chain_id = result
            .get("chain_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_string();
        let latest_block_height = sync_info
            .get("latest_block_height")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| "Missing latest_block_height in status".to_string())?;
        let latest_block_hash = sync_info
            .get("latest_block_hash")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let latest_block_time = sync_info
            .get("latest_block_time")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let syncing = sync_info
            .get("syncing")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(NodeStatus {
            chain_id,
            latest_block_height,
            latest_block_hash,
            latest_block_time,
            syncing,
            validator_account_id: result
                .get("validator_account_id")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        })
    }

    /// Send a signed transaction asynchronously (returns tx hash immediately)
    pub async fn send_tx_async(&self, signed_tx_base64: &str) -> Result<String, String> {
        let result = self
            .call("broadcast_tx_async", json!([signed_tx_base64]))
            .await?;
        result
            .as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| "Expected tx hash string".to_string())
    }

    /// Send a signed transaction and wait for it to complete
    pub async fn send_tx_commit(
        &self,
        signed_tx_base64: &str,
    ) -> Result<serde_json::Value, String> {
        self.call("broadcast_tx_commit", json!([signed_tx_base64]))
            .await
    }

    /// Get transaction status
    pub async fn tx_status(
        &self,
        tx_hash: &str,
        sender_id: &str,
    ) -> Result<serde_json::Value, String> {
        self.call("tx", json!([tx_hash, sender_id])).await
    }

    /// Get block by height
    pub async fn block_by_height(&self, height: u64) -> Result<serde_json::Value, String> {
        self.call("block", json!({"block_id": height})).await
    }

    /// Get block by hash
    pub async fn block_by_hash(&self, hash: &str) -> Result<serde_json::Value, String> {
        self.call("block", json!({"block_id": hash})).await
    }

    /// Get current gas price
    pub async fn gas_price(&self) -> Result<String, String> {
        let result = self.call("gas_price", json!([null])).await?;
        result
            .get("gas_price")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "Missing gas_price field".to_string())
    }

    /// View an access key (returns nonce + permission)
    pub async fn view_access_key(
        &self,
        account_id: &str,
        public_key: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "query",
            json!({
                "request_type": "view_access_key",
                "finality": "final",
                "account_id": account_id,
                "public_key": public_key
            }),
        )
        .await
    }

    /// Validate a Bitcoin transaction via nearcore's broadcast_bitcoin_tx RPC
    pub async fn broadcast_bitcoin_tx(&self, tx_hex: &str) -> Result<serde_json::Value, String> {
        self.call("broadcast_bitcoin_tx", json!([tx_hex])).await
    }

    /// View all access keys for an account
    pub async fn view_access_key_list(
        &self,
        account_id: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "query",
            json!({
                "request_type": "view_access_key_list",
                "finality": "final",
                "account_id": account_id
            }),
        )
        .await
    }

    /// Call a view function on a contract (read-only, no gas cost)
    pub async fn call_function(
        &self,
        account_id: &str,
        method_name: &str,
        args_base64: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "query",
            json!({
                "request_type": "call_function",
                "finality": "final",
                "account_id": account_id,
                "method_name": method_name,
                "args_base64": args_base64
            }),
        )
        .await
    }

    /// View contract state (raw key-value storage)
    pub async fn view_state(
        &self,
        account_id: &str,
        prefix_base64: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "query",
            json!({
                "request_type": "view_state",
                "finality": "final",
                "account_id": account_id,
                "prefix_base64": prefix_base64
            }),
        )
        .await
    }

    /// View contract code (WASM bytecode)
    pub async fn view_code(&self, account_id: &str) -> Result<serde_json::Value, String> {
        self.call(
            "query",
            json!({
                "request_type": "view_code",
                "finality": "final",
                "account_id": account_id
            }),
        )
        .await
    }

    /// Get current validators
    pub async fn validators(&self) -> Result<serde_json::Value, String> {
        self.call("validators", json!([null])).await
    }

    /// Send transaction with configurable wait_until finality
    /// wait_until: "NONE", "INCLUDED", "EXECUTED_OPTIMISTIC", "INCLUDED_FINAL", "EXECUTED", "FINAL"
    pub async fn send_tx(
        &self,
        signed_tx_base64: &str,
        wait_until: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "send_tx",
            json!({
                "signed_tx_base64": signed_tx_base64,
                "wait_until": wait_until
            }),
        )
        .await
    }

    /// Get transaction status with full receipts (EXPERIMENTAL_tx_status)
    pub async fn tx_status_with_receipts(
        &self,
        tx_hash: &str,
        sender_id: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "EXPERIMENTAL_tx_status",
            json!({
                "tx_hash": tx_hash,
                "sender_account_id": sender_id,
                "wait_until": "EXECUTED"
            }),
        )
        .await
    }

    /// Get a chunk by chunk hash
    pub async fn chunk_by_hash(&self, chunk_hash: &str) -> Result<serde_json::Value, String> {
        self.call("chunk", json!({"chunk_id": chunk_hash})).await
    }

    /// Get a chunk by block hash + shard ID
    pub async fn chunk_by_block_shard(
        &self,
        block_id: serde_json::Value,
        shard_id: u64,
    ) -> Result<serde_json::Value, String> {
        self.call("chunk", json!({"block_id": block_id, "shard_id": shard_id}))
            .await
    }

    /// Get a receipt by receipt ID
    pub async fn receipt(&self, receipt_id: &str) -> Result<serde_json::Value, String> {
        self.call("EXPERIMENTAL_receipt", json!({"receipt_id": receipt_id}))
            .await
    }

    /// Get state changes in a block
    pub async fn changes_in_block(
        &self,
        block_reference: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call("EXPERIMENTAL_changes_in_block", block_reference)
            .await
    }

    /// Get specific state changes by type
    pub async fn changes(&self, params: serde_json::Value) -> Result<serde_json::Value, String> {
        self.call("EXPERIMENTAL_changes", params).await
    }

    /// Get protocol config at a given block
    pub async fn protocol_config(
        &self,
        block_reference: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call("EXPERIMENTAL_protocol_config", block_reference)
            .await
    }

    /// Get genesis config
    pub async fn genesis_config(&self) -> Result<serde_json::Value, String> {
        self.call("EXPERIMENTAL_genesis_config", json!({})).await
    }

    /// Node health check
    pub async fn health(&self) -> Result<serde_json::Value, String> {
        self.call("health", json!({})).await
    }

    /// Light client execution outcome proof
    pub async fn light_client_proof(
        &self,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call("EXPERIMENTAL_light_client_proof", params).await
    }

    /// Next light client block
    pub async fn next_light_client_block(
        &self,
        last_block_hash: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "next_light_client_block",
            json!({"last_block_hash": last_block_hash}),
        )
        .await
    }

    /// Validators ordered by stake
    pub async fn validators_ordered(
        &self,
        block_id: Option<serde_json::Value>,
    ) -> Result<serde_json::Value, String> {
        match block_id {
            Some(id) => {
                self.call("EXPERIMENTAL_validators_ordered", json!({"block_id": id}))
                    .await
            }
            None => {
                self.call("EXPERIMENTAL_validators_ordered", json!([null]))
                    .await
            }
        }
    }

    /// Congestion level for a shard
    pub async fn congestion_level(
        &self,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        self.call("EXPERIMENTAL_congestion_level", params).await
    }

    /// Network info from nearcore
    pub async fn network_info(&self) -> Result<serde_json::Value, String> {
        self.call("network_info", json!({})).await
    }

    /// Client config
    pub async fn client_config(&self) -> Result<serde_json::Value, String> {
        self.call("client_config", json!({})).await
    }

    /// Gas price at a specific block
    pub async fn gas_price_at_block(&self, block_id: serde_json::Value) -> Result<String, String> {
        let result = self.call("gas_price", json!([block_id])).await?;
        result
            .get("gas_price")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "Missing gas_price field".to_string())
    }

    /// Query with configurable block reference
    pub async fn query_at_block(
        &self,
        request_type: &str,
        params: serde_json::Value,
        block_ref: serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let mut query_params = params.as_object().cloned().unwrap_or_default();
        query_params.insert("request_type".to_string(), json!(request_type));
        // Merge block reference
        if let Some(obj) = block_ref.as_object() {
            for (k, v) in obj {
                query_params.insert(k.clone(), v.clone());
            }
        }
        self.call("query", json!(query_params)).await
    }

    /// View gas key nonces
    pub async fn view_gas_key_nonces(
        &self,
        account_id: &str,
        public_key: &str,
    ) -> Result<serde_json::Value, String> {
        self.call(
            "query",
            json!({
                "request_type": "view_gas_key_nonces",
                "finality": "final",
                "account_id": account_id,
                "public_key": public_key
            }),
        )
        .await
    }

    /// Check if the nearcore node is reachable
    pub async fn is_connected(&self) -> bool {
        self.status().await.is_ok()
    }
}

#[derive(Debug)]
pub struct AccountView {
    pub amount: String,
    pub locked: String,
    pub block_height: u64,
    pub block_hash: String,
}

impl AccountView {
    /// Convert yoctoBIT balance to BTC-like (satoshi) value.
    /// 1 satoshi = 10^16 yoctoBIT (from genesis_builder conversion)
    pub fn balance_as_btc(&self) -> f64 {
        let yocto: u128 = self.amount.parse().unwrap_or(0);
        let satoshis = yocto / YOCTO_PER_SATOSHI;
        satoshis as f64 / 100_000_000.0 // Convert satoshis to BTC
    }

    /// Get balance in satoshis
    pub fn balance_as_satoshis(&self) -> u64 {
        let yocto: u128 = self.amount.parse().unwrap_or(0);
        (yocto / YOCTO_PER_SATOSHI) as u64
    }

    /// Get locked (staked) balance in BTC
    pub fn locked_as_btc(&self) -> f64 {
        let yocto: u128 = self.locked.parse().unwrap_or(0);
        let satoshis = yocto / YOCTO_PER_SATOSHI;
        satoshis as f64 / 100_000_000.0
    }
}

#[derive(Debug)]
pub struct NodeStatus {
    pub chain_id: String,
    pub latest_block_height: u64,
    pub latest_block_hash: String,
    pub latest_block_time: String,
    pub syncing: bool,
    pub validator_account_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::NearClient;
    use crate::tx_translator::YOCTO_PER_SATOSHI;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    // ---------- Mock HTTP server helpers ----------

    /// Spawn a local TCP server that replies with the given status and body
    /// to every incoming HTTP request. Returns the base URL (http://host:port).
    /// Returns Err when the sandbox blocks `bind` (EPERM) so async tests can
    /// skip gracefully instead of failing.
    fn start_mock_server(status: u16, body: String) -> Result<String, String> {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e) => {
                return Err(format!("bind failed: {}", e));
            }
        };
        let addr = listener.local_addr().map_err(|e| e.to_string())?;
        let url = format!("http://{}", addr);
        thread::spawn(move || {
            for mut s in listener.incoming().flatten() {
                let mut buf = [0u8; 8192];
                let _ = s.read(&mut buf);
                let status_text = match status {
                    200 => "200 OK",
                    404 => "404 Not Found",
                    500 => "500 Internal Server Error",
                    _ => "200 OK",
                };
                let resp = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status_text,
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
                let _ = s.flush();
            }
        });
        Ok(url)
    }

    fn json_rpc_result(result: serde_json::Value) -> String {
        serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": "btcrpc",
            "result": result
        }))
        .unwrap()
    }

    fn json_rpc_error(err: serde_json::Value) -> String {
        serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": "btcrpc",
            "error": err
        }))
        .unwrap()
    }

    /// Return a URL that will reliably trigger "request failed" even under
    /// the sandbox proxy. `http://127.0.0.1:1` goes via proxy and yields
    /// HTTP 502 instead; a builder-invalid URL fails before network.
    fn unreachable_url() -> String {
        // Empty URL triggers `builder error` → `NEAR RPC request failed`
        // both with and without proxy, no DNS or connection needed.
        "not-a-url".to_string()
    }

    // ---------- Pure-function tests: AccountView ----------

    #[test]
    fn test_balance_as_btc_zero() {
        let view = super::AccountView {
            amount: "0".to_string(),
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_btc(), 0.0);
        assert_eq!(view.balance_as_satoshis(), 0);
        assert_eq!(view.locked_as_btc(), 0.0);
    }

    #[test]
    fn test_balance_as_btc_one_satoshi() {
        // 1 sat = 10^16 yoctoBIT
        let amount = (YOCTO_PER_SATOSHI).to_string();
        let view = super::AccountView {
            amount,
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 1);
        let btc = view.balance_as_btc();
        assert!((btc - 0.00000001).abs() < 1e-12, "got {}", btc);
    }

    #[test]
    fn test_balance_as_btc_one_btc() {
        // 1 BTC = 10^8 sat = 10^24 yoctoBIT
        let yocto: u128 = 100_000_000 * YOCTO_PER_SATOSHI;
        assert_eq!(yocto, 10u128.pow(24));
        let view = super::AccountView {
            amount: yocto.to_string(),
            locked: yocto.to_string(),
            block_height: 1,
            block_hash: "abc".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 100_000_000);
        assert!((view.balance_as_btc() - 1.0).abs() < 1e-9);
        assert!((view.locked_as_btc() - 1.0).abs() < 1e-9);
    }

    #[test]
    fn test_balance_as_btc_half_btc() {
        let yocto = 50_000_000u128 * YOCTO_PER_SATOSHI;
        let view = super::AccountView {
            amount: yocto.to_string(),
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 50_000_000);
        assert!((view.balance_as_btc() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn test_balance_as_btc_truncation_below_one_satoshi() {
        // Anything below 1 sat truncates to 0
        let view = super::AccountView {
            amount: (YOCTO_PER_SATOSHI - 1).to_string(),
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 0);
        assert_eq!(view.balance_as_btc(), 0.0);
    }

    #[test]
    fn test_balance_as_btc_truncation_remainder() {
        // YOCTO_PER_SATOSHI + (YOCTO_PER_SATOSHI/2) → still 1 sat
        let amount = (YOCTO_PER_SATOSHI + YOCTO_PER_SATOSHI / 2).to_string();
        let view = super::AccountView {
            amount,
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 1);
        assert!((view.balance_as_btc() - 0.00000001).abs() < 1e-12);
        // 2.9 sat → 2 sat
        let amount2 = (YOCTO_PER_SATOSHI * 2 + YOCTO_PER_SATOSHI * 9 / 10).to_string();
        let view2 = super::AccountView {
            amount: amount2,
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view2.balance_as_satoshis(), 2);
    }

    #[test]
    fn test_balance_as_btc_precision() {
        // Check f64 precision for small amounts and large boundary
        // 100 sat = 0.000001 BTC
        let yocto = 100u128 * YOCTO_PER_SATOSHI;
        let view = super::AccountView {
            amount: yocto.to_string(),
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 100);
        assert!((view.balance_as_btc() - 0.000001).abs() < 1e-12);

        // 1 sat precision
        let view_sat = super::AccountView {
            amount: YOCTO_PER_SATOSHI.to_string(),
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        // This is the smallest non-zero BTC representable
        assert!(view_sat.balance_as_btc() > 0.0);
        assert!((view_sat.balance_as_btc() - 1e-8).abs() < 1e-15);

        // Sub-satoshi truncates to zero with full precision
        let view_small = super::AccountView {
            amount: "9999999999999999".to_string(), // < 1e16
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view_small.balance_as_btc(), 0.0);
    }

    #[test]
    fn test_balance_as_btc_malformed_amounts() {
        for malformed in &[
            "",
            "abc",
            " 100",
            "100 ",
            " 100 ",
            "-100",
            "123.45",
            "0x10",
            "1e10",
            "not_a_number",
            "--1",
            "++1",
            "12 34",
            "\t123",
            "123\n",
        ] {
            let view = super::AccountView {
                amount: malformed.to_string(),
                locked: "0".to_string(),
                block_height: 0,
                block_hash: "".to_string(),
            };
            assert_eq!(
                view.balance_as_btc(),
                0.0,
                "malformed amount {:?} should yield 0 BTC",
                malformed
            );
            assert_eq!(
                view.balance_as_satoshis(),
                0,
                "malformed amount {:?} should yield 0 sat",
                malformed
            );
        }
    }

    #[test]
    fn test_locked_as_btc_malformed() {
        for malformed in &["", "xyz", "-5", "10.5"] {
            let view = super::AccountView {
                amount: "0".to_string(),
                locked: malformed.to_string(),
                block_height: 0,
                block_hash: "".to_string(),
            };
            assert_eq!(
                view.locked_as_btc(),
                0.0,
                "locked {:?} should be 0",
                malformed
            );
        }
    }

    #[test]
    fn test_balance_as_btc_overflow_string() {
        // u128::MAX as string still parses
        let max = u128::MAX.to_string();
        let view = super::AccountView {
            amount: max.clone(),
            locked: max,
            block_height: 0,
            block_hash: "".to_string(),
        };
        // Should not panic; satoshis = MAX / 1e16, cast to u64 truncates.
        let sats: u64 = (u128::MAX / YOCTO_PER_SATOSHI) as u64;
        assert_eq!(view.balance_as_satoshis(), sats);
        // Balance as BTC is huge but finite
        assert!(view.balance_as_btc() > 0.0);
        assert!(view.balance_as_btc().is_finite());
        assert!(view.locked_as_btc().is_finite());

        // One more than u128::MAX fails to parse → 0
        // "340282366920938463463374607431768211456" is MAX+1
        let overflow_str = "340282366920938463463374607431768211456";
        let view_over = super::AccountView {
            amount: overflow_str.to_string(),
            locked: overflow_str.to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view_over.balance_as_btc(), 0.0);
        assert_eq!(view_over.balance_as_satoshis(), 0);
    }

    #[test]
    fn test_balance_as_satoshis_zero_and_small() {
        let view = super::AccountView {
            amount: "0".to_string(),
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 0);

        let view = super::AccountView {
            amount: "1".to_string(),
            locked: "0".to_string(),
            block_height: 0,
            block_hash: "".to_string(),
        };
        assert_eq!(view.balance_as_satoshis(), 0);
    }

    #[test]
    fn test_account_view_fields() {
        let v = super::AccountView {
            amount: "1000000000000000000000000".to_string(), // 1 BTC in yocto
            locked: "500000000000000000000000".to_string(),  // 0.5 BTC
            block_height: 12345,
            block_hash: "deadbeef".to_string(),
        };
        assert_eq!(v.balance_as_satoshis(), 100_000_000);
        assert!((v.locked_as_btc() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn test_node_status_struct_construction() {
        let ns = super::NodeStatus {
            chain_id: "test".to_string(),
            latest_block_height: 42,
            latest_block_hash: "abc".to_string(),
            latest_block_time: "123".to_string(),
            syncing: true,
            validator_account_id: Some("validator.test".to_string()),
        };
        assert_eq!(ns.chain_id, "test");
        assert_eq!(ns.latest_block_height, 42);
        assert!(ns.syncing);
        assert_eq!(ns.validator_account_id.as_deref(), Some("validator.test"));

        let ns2 = super::NodeStatus {
            chain_id: "unknown".to_string(),
            latest_block_height: 0,
            latest_block_hash: "".to_string(),
            latest_block_time: "".to_string(),
            syncing: false,
            validator_account_id: None,
        };
        assert!(ns2.validator_account_id.is_none());
    }

    #[test]
    fn test_near_client_new_does_not_panic() {
        let c = NearClient::new("http://127.0.0.1:1".to_string());
        let _ = c;
        let c2 = NearClient::new("".to_string());
        let _ = c2;
        let c3 = NearClient::new("http://invalid.invalid".to_string());
        let _ = c3;
    }

    // ---------- Async tests: call error paths ----------

    #[tokio::test]
    async fn test_call_invalid_url_returns_request_failed() {
        let client = NearClient::new(unreachable_url());
        let err = client.call("status", json!([])).await.unwrap_err();
        assert!(
            err.contains("NEAR RPC request failed"),
            "expected request failed, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_call_http_404() {
        let url = match start_mock_server(404, "{}".to_string()) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.call("status", json!([])).await.unwrap_err();
        assert!(
            err.contains("NEAR RPC HTTP error: 404"),
            "expected 404 error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_call_http_500() {
        let url = match start_mock_server(500, "{}".to_string()) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.call("status", json!([])).await.unwrap_err();
        assert!(
            err.contains("NEAR RPC HTTP error: 500"),
            "expected 500 error, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_call_rpc_error() {
        let body = json_rpc_error(json!({"code": -32000, "message": "test error"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.call("view_account", json!({})).await.unwrap_err();
        assert!(
            err.contains("NEAR RPC error"),
            "expected RPC error, got: {}",
            err
        );
        assert!(err.contains("test error"));
    }

    #[tokio::test]
    async fn test_call_missing_result() {
        // No "result" and no "error" → Missing 'result'
        let body = serde_json::to_string(&json!({"jsonrpc": "2.0", "id": "btcrpc"})).unwrap();
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.call("status", json!([])).await.unwrap_err();
        assert_eq!(err, "Missing 'result' in NEAR RPC response");
    }

    #[tokio::test]
    async fn test_call_parse_failure() {
        let url = match start_mock_server(200, "not json at all {{{".to_string()) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.call("status", json!([])).await.unwrap_err();
        assert!(
            err.contains("Failed to parse NEAR RPC response"),
            "expected parse failure, got: {}",
            err
        );
    }

    #[tokio::test]
    async fn test_call_success() {
        let body = json_rpc_result(json!({"hello": "world", "n": 42}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let res = client.call("status", json!([])).await.unwrap();
        assert_eq!(res["hello"], "world");
        assert_eq!(res["n"], 42);
    }

    // ---------- view_account ----------

    #[tokio::test]
    async fn test_view_account_missing_amount_error() {
        let body = json_rpc_result(json!({
            "locked": "0",
            "block_height": 123,
            "block_hash": "abc"
        }));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.view_account("test.near").await.unwrap_err();
        assert_eq!(err, "Missing 'amount' in view_account response");
    }

    #[tokio::test]
    async fn test_view_account_missing_amount_via_invalid_type() {
        // amount is not a string (e.g. number) → also missing
        let body = json_rpc_result(json!({"amount": 12345, "locked": "0"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.view_account("x.near").await.unwrap_err();
        assert!(err.contains("Missing 'amount'"));
    }

    #[tokio::test]
    async fn test_view_account_success() {
        let body = json_rpc_result(json!({
            "amount": "1000000000000000000000000",
            "locked": "500000000000000000000000",
            "block_height": 999,
            "block_hash": "deadbeef"
        }));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let view = client.view_account("alice.near").await.unwrap();
        assert_eq!(view.amount, "1000000000000000000000000");
        assert_eq!(view.locked, "500000000000000000000000");
        assert_eq!(view.block_height, 999);
        assert_eq!(view.block_hash, "deadbeef");
        assert!((view.balance_as_btc() - 1.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn test_view_account_success_with_defaults() {
        // locked, block_height, block_hash missing → defaults
        let body = json_rpc_result(json!({"amount": "10000000000000000"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let view = client.view_account("bob.near").await.unwrap();
        assert_eq!(view.locked, "0");
        assert_eq!(view.block_height, 0);
        assert_eq!(view.block_hash, "");
        assert_eq!(view.balance_as_satoshis(), 1);
    }

    #[tokio::test]
    async fn test_view_account_invalid_url() {
        let client = NearClient::new(unreachable_url());
        let err = client.view_account("x.near").await.unwrap_err();
        assert!(err.contains("NEAR RPC request failed"));
    }

    // ---------- status ----------

    #[tokio::test]
    async fn test_status_missing_height_error() {
        let body = json_rpc_result(json!({
            "chain_id": "test",
            "sync_info": {
                "latest_block_hash": "abc"
                // latest_block_height missing
            }
        }));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.status().await.unwrap_err();
        assert_eq!(err, "Missing latest_block_height in status");
    }

    #[tokio::test]
    async fn test_status_missing_height_top_level() {
        // No sync_info, and no top-level height either
        let body = json_rpc_result(json!({"chain_id": "test"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.status().await.unwrap_err();
        assert!(err.contains("Missing latest_block_height"));
    }

    #[tokio::test]
    async fn test_status_success_with_sync_info() {
        let body = json_rpc_result(json!({
            "chain_id": "mainnet",
            "sync_info": {
                "latest_block_height": 123456,
                "latest_block_hash": "abc123",
                "latest_block_time": "1700000000000000000",
                "syncing": false
            },
            "validator_account_id": "validator.near"
        }));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let status = client.status().await.unwrap();
        assert_eq!(status.chain_id, "mainnet");
        assert_eq!(status.latest_block_height, 123456);
        assert_eq!(status.latest_block_hash, "abc123");
        assert_eq!(status.latest_block_time, "1700000000000000000");
        assert!(!status.syncing);
        assert_eq!(
            status.validator_account_id.as_deref(),
            Some("validator.near")
        );
    }

    #[tokio::test]
    async fn test_status_success_without_sync_info() {
        // No sync_info → uses result directly as sync_info
        let body = json_rpc_result(json!({
            "chain_id": "testnet",
            "latest_block_height": 777,
            "latest_block_hash": "xyz",
            "latest_block_time": "12345",
            "syncing": true
        }));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let status = client.status().await.unwrap();
        assert_eq!(status.latest_block_height, 777);
        assert_eq!(status.latest_block_hash, "xyz");
        assert!(status.syncing);
        assert!(status.validator_account_id.is_none());
    }

    #[tokio::test]
    async fn test_status_success_with_defaults() {
        // chain_id missing → "unknown", hash/time missing → "", syncing missing → false
        let body = json_rpc_result(json!({
            "sync_info": {
                "latest_block_height": 42
            }
        }));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let status = client.status().await.unwrap();
        assert_eq!(status.chain_id, "unknown");
        assert_eq!(status.latest_block_height, 42);
        assert_eq!(status.latest_block_hash, "");
        assert_eq!(status.latest_block_time, "");
        assert!(!status.syncing);
    }

    #[tokio::test]
    async fn test_status_invalid_url() {
        let client = NearClient::new(unreachable_url());
        let err = client.status().await.unwrap_err();
        assert!(err.contains("NEAR RPC request failed"));
    }

    // ---------- send_tx_async / gas_price ----------

    #[tokio::test]
    async fn test_send_tx_async_non_string_result_error() {
        let body = json_rpc_result(json!(12345));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.send_tx_async("dGVzdA==").await.unwrap_err();
        assert_eq!(err, "Expected tx hash string");
    }

    #[tokio::test]
    async fn test_send_tx_async_success() {
        let body = json_rpc_result(json!("TxHash123=="));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let hash = client.send_tx_async("dGVzdA==").await.unwrap();
        assert_eq!(hash, "TxHash123==");
    }

    #[tokio::test]
    async fn test_gas_price_missing_field_error() {
        let body = json_rpc_result(json!({"gas_price_usd": "0.001"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client.gas_price().await.unwrap_err();
        assert_eq!(err, "Missing gas_price field");
    }

    #[tokio::test]
    async fn test_gas_price_success() {
        let body = json_rpc_result(json!({"gas_price": "100000000000"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let price = client.gas_price().await.unwrap();
        assert_eq!(price, "100000000000");
    }

    #[tokio::test]
    async fn test_gas_price_at_block_missing_field() {
        let body = json_rpc_result(json!({"other": "field"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let err = client
            .gas_price_at_block(json!({"block_id": 123}))
            .await
            .unwrap_err();
        assert_eq!(err, "Missing gas_price field");
    }

    #[tokio::test]
    async fn test_gas_price_at_block_success() {
        let body = json_rpc_result(json!({"gas_price": "99999"}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        let price = client
            .gas_price_at_block(json!({"block_id": 1}))
            .await
            .unwrap();
        assert_eq!(price, "99999");
    }

    // ---------- is_connected ----------

    #[tokio::test]
    async fn test_is_connected_invalid_url_returns_false() {
        let client = NearClient::new(unreachable_url());
        assert!(!client.is_connected().await);
    }

    #[tokio::test]
    async fn test_is_connected_success_returns_true() {
        let body = json_rpc_result(json!({
            "chain_id": "test",
            "sync_info": {"latest_block_height": 1}
        }));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        assert!(client.is_connected().await);
    }

    #[tokio::test]
    async fn test_is_connected_missing_height_returns_false() {
        let body = json_rpc_result(json!({"chain_id": "test", "sync_info": {}}));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        assert!(!client.is_connected().await);
    }

    #[tokio::test]
    async fn test_is_connected_rpc_error_returns_false() {
        let body = json_rpc_error(json!("always fails"));
        let url = match start_mock_server(200, body) {
            Ok(u) => u,
            Err(_) => return,
        };
        let client = NearClient::new(url);
        assert!(!client.is_connected().await);
    }

    // ---------- All public methods error branches via invalid URL ----------
    #[tokio::test]
    async fn test_all_methods_invalid_url_returns_request_failed() {
        let client = NearClient::new(unreachable_url());
        let check = |err: String, method: &str| {
            assert!(
                err.contains("NEAR RPC request failed"),
                "{} should be request failed, got: {}",
                method,
                err
            );
        };
        check(
            client.view_account("a.near").await.unwrap_err(),
            "view_account",
        );
        check(client.status().await.unwrap_err(), "status");
        check(
            client.send_tx_async("dGVzdA==").await.unwrap_err(),
            "send_tx_async",
        );
        check(
            client.send_tx_commit("dGVzdA==").await.unwrap_err(),
            "send_tx_commit",
        );
        check(
            client.tx_status("hash", "sender.near").await.unwrap_err(),
            "tx_status",
        );
        check(
            client.block_by_height(100).await.unwrap_err(),
            "block_by_height",
        );
        check(
            client.block_by_hash("abc").await.unwrap_err(),
            "block_by_hash",
        );
        check(client.gas_price().await.unwrap_err(), "gas_price");
        check(
            client
                .view_access_key("a.near", "ed25519:AAA")
                .await
                .unwrap_err(),
            "view_access_key",
        );
        check(
            client.broadcast_bitcoin_tx("aabbcc").await.unwrap_err(),
            "broadcast_bitcoin_tx",
        );
        check(
            client.view_access_key_list("a.near").await.unwrap_err(),
            "view_access_key_list",
        );
        check(
            client
                .call_function("c.near", "meth", "aGVsbG8=")
                .await
                .unwrap_err(),
            "call_function",
        );
        check(
            client.view_state("c.near", "cHJlZml4").await.unwrap_err(),
            "view_state",
        );
        check(client.view_code("c.near").await.unwrap_err(), "view_code");
        check(client.validators().await.unwrap_err(), "validators");
        check(
            client.send_tx("dGVzdA==", "EXECUTED").await.unwrap_err(),
            "send_tx",
        );
        check(
            client
                .tx_status_with_receipts("hash", "sender.near")
                .await
                .unwrap_err(),
            "tx_status_with_receipts",
        );
        check(
            client.chunk_by_hash("chunkhash").await.unwrap_err(),
            "chunk_by_hash",
        );
        check(
            client
                .chunk_by_block_shard(json!({"block_id": 1}), 0)
                .await
                .unwrap_err(),
            "chunk_by_block_shard",
        );
        check(client.receipt("receiptid").await.unwrap_err(), "receipt");
        check(
            client
                .changes_in_block(json!({"block_id": 1}))
                .await
                .unwrap_err(),
            "changes_in_block",
        );
        check(
            client.changes(json!({"x": 1})).await.unwrap_err(),
            "changes",
        );
        check(
            client
                .protocol_config(json!({"block_id": 1}))
                .await
                .unwrap_err(),
            "protocol_config",
        );
        check(client.genesis_config().await.unwrap_err(), "genesis_config");
        check(client.health().await.unwrap_err(), "health");
        check(
            client
                .light_client_proof(json!({"x": 1}))
                .await
                .unwrap_err(),
            "light_client_proof",
        );
        check(
            client.next_light_client_block("abc").await.unwrap_err(),
            "next_light_client_block",
        );
        // validators_ordered both arms
        check(
            client.validators_ordered(None).await.unwrap_err(),
            "validators_ordered None",
        );
        check(
            client
                .validators_ordered(Some(json!({"block_id": 1})))
                .await
                .unwrap_err(),
            "validators_ordered Some",
        );
        check(
            client.congestion_level(json!({"x": 1})).await.unwrap_err(),
            "congestion_level",
        );
        check(client.network_info().await.unwrap_err(), "network_info");
        check(client.client_config().await.unwrap_err(), "client_config");
        check(
            client
                .gas_price_at_block(json!({"block_id": 1}))
                .await
                .unwrap_err(),
            "gas_price_at_block",
        );
        check(
            client
                .query_at_block(
                    "view_account",
                    json!({"account_id": "a.near"}),
                    json!({"block_id": 1}),
                )
                .await
                .unwrap_err(),
            "query_at_block",
        );
        check(
            client
                .view_gas_key_nonces("a.near", "ed25519:AAA")
                .await
                .unwrap_err(),
            "view_gas_key_nonces",
        );
        // call directly
        check(
            client.call("some_method", json!({})).await.unwrap_err(),
            "call",
        );
    }

    #[tokio::test]
    async fn test_query_at_block_with_non_object_params() {
        let client = NearClient::new(unreachable_url());
        // params is not an object → defaults to empty map
        // Still should attempt RPC and fail with request failed
        let err = client
            .query_at_block("view_account", json!([1, 2, 3]), json!({"block_id": 1}))
            .await
            .unwrap_err();
        assert!(err.contains("NEAR RPC request failed"));
    }

    #[tokio::test]
    async fn test_query_at_block_with_non_object_block_ref() {
        let client = NearClient::new(unreachable_url());
        let err = client
            .query_at_block(
                "view_account",
                json!({"account_id": "a.near"}),
                json!([1, 2]), // not an object
            )
            .await
            .unwrap_err();
        assert!(err.contains("NEAR RPC request failed"));
    }
}
