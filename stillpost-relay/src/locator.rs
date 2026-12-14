//! The home as a front for the key transparency log (relay draft,
//! "locator-get", "locator-resolve", "locator-publish"; locator draft,
//! "Key transparency", "Merge delay", "Staged updates and the veto
//! window").
//!
//! This reference runs the log in-process: the home is its own log
//! operator, signs heads with its home key, and is its own single
//! witness (f = 0). The wire forms the -00 CDDL leaves open are pinned
//! in `pamp::kt` and recorded for -01.
//!
//! - **publish** verifies the record under the signer rules, rejects a
//!   version that is not above every version seen for the account,
//!   withdraws a still-pending older record of the same account (the
//!   merge delay's withdrawal rule), records `contact-token -> label`,
//!   and answers with the tree size at which the record will appear
//!   and the time its merge delay ends;
//! - **merge** happens lazily: before any locator operation, every
//!   pending record whose delay has elapsed is appended, in commit
//!   order;
//! - **get** serves the highest merged version whose effective time
//!   has arrived, with its proof filled in, and a later merged version
//!   whose effective time is still ahead as the staged record. A home
//!   keeps serving the current record until a staged one takes effect,
//!   and a veto (a higher version effective no later) wins by the
//!   version rule alone;
//! - **resolve** maps a contact token to the label through the index.

use std::collections::HashMap;
use std::sync::Arc;

use crate::store::Store;

use pamp::cbor::Value;
use pamp::crypto::{RootSecretKey, root_sign};
use pamp::{
    KtHead, KtLog, KtProof, LocatorGetRequest, LocatorGetResponse, LocatorPublishResponse,
    LocatorRecord, LocatorResolveResponse, SignedHead, encode_consistency, encode_inclusion,
    kt_label, locator_entry,
};

/// The locator draft's default merge delay: 24 hours.
pub const DEFAULT_MERGE_DELAY: u64 = 24 * 60 * 60;

/// Why a locator operation failed, mapped onto relay error codes by the
/// dispatcher.
#[derive(Debug)]
pub enum LocatorError {
    /// The record does not verify (code 7, proof-invalid).
    Invalid(String),
    /// The version is not above every version seen (code 8).
    Stale,
    /// No record, or no index entry (code 9).
    NotFound,
    /// Malformed request (code 2).
    Malformed(String),
    /// The durable store failed (code 10).
    Internal(String),
}

impl From<crate::store::StoreError> for LocatorError {
    fn from(e: crate::store::StoreError) -> Self {
        LocatorError::Internal(e.0)
    }
}

struct Pending {
    record: LocatorRecord,
    merge_at: u64,
}

/// The log, the records behind its leaves, the pending queue and the
/// contact index.
pub struct LocatorLog {
    log: KtLog,
    /// The record behind every leaf, by leaf index.
    records: Vec<LocatorRecord>,
    /// Leaf indices per label, in merge order.
    by_label: HashMap<[u8; 32], Vec<u64>>,
    pending: Vec<Pending>,
    /// contact-token -> label (locator draft, "Design").
    index: HashMap<[u8; 32], [u8; 32]>,
    merge_delay: u64,
    /// Write-through persistence; `None` keeps the log in memory only.
    store: Option<Arc<Store>>,
}

impl Default for LocatorLog {
    fn default() -> Self {
        Self::new(DEFAULT_MERGE_DELAY)
    }
}

impl LocatorLog {
    pub fn new(merge_delay: u64) -> Self {
        LocatorLog {
            log: KtLog::new(),
            records: Vec::new(),
            by_label: HashMap::new(),
            pending: Vec::new(),
            index: HashMap::new(),
            merge_delay,
            store: None,
        }
    }

    /// Changes the merge delay, keeping everything already logged.
    pub fn set_merge_delay(&mut self, seconds: u64) {
        self.merge_delay = seconds;
    }

    /// Rebuilds the log from a store snapshot and writes through to the
    /// store from now on. Leaves are recomputed from their records, so
    /// the root after a restart equals the root before it.
    pub fn restore(
        &mut self,
        store: Arc<Store>,
        leaves: &[Vec<u8>],
        pending: &[(Vec<u8>, u64)],
        index: &[([u8; 32], [u8; 32])],
    ) -> Result<(), LocatorError> {
        let decode = |b: &[u8]| {
            LocatorRecord::decode(b)
                .map_err(|e| LocatorError::Internal(format!("stored record: {e}")))
        };
        for bytes in leaves {
            let record = decode(bytes)?;
            let entry =
                locator_entry(&record).map_err(|e| LocatorError::Internal(e.to_string()))?;
            let i = self.log.len();
            self.log.append(entry.leaf_hash());
            self.by_label.entry(entry.label).or_default().push(i);
            self.records.push(record);
        }
        for (bytes, merge_at) in pending {
            self.pending.push(Pending {
                record: decode(bytes)?,
                merge_at: *merge_at,
            });
        }
        self.index.extend(index.iter().copied());
        self.store = Some(store);
        Ok(())
    }

    /// Appends every pending record whose merge delay has elapsed, in
    /// commit order.
    pub fn merge_due(&mut self, now: u64) -> Result<(), LocatorError> {
        if !self.pending.iter().any(|p| p.merge_at <= now) {
            return Ok(());
        }
        // Durable first: the merged records and the remaining queue in
        // one transaction, then memory.
        if let Some(store) = &self.store {
            let mut leaves = Vec::new();
            let mut rest = Vec::new();
            for p in &self.pending {
                let bytes = p
                    .record
                    .encode()
                    .map_err(|e| LocatorError::Internal(e.to_string()))?;
                if p.merge_at <= now {
                    leaves.push(bytes);
                } else {
                    rest.push((bytes, p.merge_at));
                }
            }
            store.kt_merge(self.log.len(), &leaves, &rest)?;
        }
        let (due, rest): (Vec<_>, Vec<_>) = self.pending.drain(..).partition(|p| p.merge_at <= now);
        self.pending = rest;
        for p in due {
            let entry =
                locator_entry(&p.record).map_err(|e| LocatorError::Invalid(e.to_string()))?;
            let index = self.log.len();
            self.log.append(entry.leaf_hash());
            self.by_label.entry(entry.label).or_default().push(index);
            self.records.push(p.record);
        }
        Ok(())
    }

    fn highest_version(&self, label: &[u8; 32]) -> Option<u64> {
        let merged = self
            .by_label
            .get(label)
            .and_then(|ix| ix.iter().map(|&i| self.records[i as usize].version).max());
        let pending = self
            .pending
            .iter()
            .filter(|p| kt_label(&p.record.account_id) == *label)
            .map(|p| p.record.version)
            .max();
        merged.max(pending)
    }

    /// locator-publish.
    pub fn publish(
        &mut self,
        mut record: LocatorRecord,
        now: u64,
    ) -> Result<LocatorPublishResponse, LocatorError> {
        self.merge_due(now)?;
        record
            .verify_signature(now)
            .map_err(|e| LocatorError::Invalid(e.to_string()))?;
        let label = kt_label(&record.account_id);
        // Versioning: only a higher version is accepted. A merged
        // record is permanent; a still-pending one is withdrawn by the
        // newer commit (locator draft, "Merge delay").
        if let Some(seen) = self.highest_version(&label) {
            if record.version <= seen {
                return Err(LocatorError::Stale);
            }
        }
        // The proof field is the log's to fill; whatever the publisher
        // put there is dropped (locator draft, "Signing").
        record.kt_proof = log_proof(0, &[]);
        let merge_at = now.saturating_add(self.merge_delay);
        // Durable first: the index entry and the new pending queue (the
        // withdrawn record gone, this one added), then memory.
        if let Some(store) = &self.store {
            let mut queue = Vec::new();
            for p in &self.pending {
                if kt_label(&p.record.account_id) != label {
                    let bytes = p
                        .record
                        .encode()
                        .map_err(|e| LocatorError::Internal(e.to_string()))?;
                    queue.push((bytes, p.merge_at));
                }
            }
            let bytes = record
                .encode()
                .map_err(|e| LocatorError::Internal(e.to_string()))?;
            queue.push((bytes, merge_at));
            store.kt_index(&record.contact_token, &label)?;
            store.kt_merge(self.log.len(), &[], &queue)?;
        }
        self.pending
            .retain(|p| kt_label(&p.record.account_id) != label);
        self.index.insert(record.contact_token, label);
        self.pending.push(Pending { record, merge_at });
        let expected_size = self.log.len() + self.pending.len() as u64;
        // A zero delay merges at once.
        self.merge_due(now)?;
        Ok(LocatorPublishResponse {
            expected_size,
            merge_at,
        })
    }

    /// locator-resolve.
    pub fn resolve(
        &mut self,
        token: &[u8; 32],
        now: u64,
        home: &RootSecretKey,
    ) -> Result<LocatorResolveResponse, LocatorError> {
        self.merge_due(now)?;
        let label = *self.index.get(token).ok_or(LocatorError::NotFound)?;
        Ok(LocatorResolveResponse {
            label,
            head: self.signed_head(home),
        })
    }

    /// locator-get.
    pub fn get(
        &mut self,
        req: &LocatorGetRequest,
        now: u64,
        home: &RootSecretKey,
    ) -> Result<LocatorGetResponse, LocatorError> {
        self.merge_due(now)?;
        let indices = self
            .by_label
            .get(&req.label)
            .ok_or(LocatorError::NotFound)?;
        let in_effect = |i: &&u64| {
            self.records[**i as usize]
                .effective_time
                .is_none_or(|t| t <= now)
        };
        let current = *indices
            .iter()
            .filter(in_effect)
            .max_by_key(|&&i| self.records[i as usize].version)
            .ok_or(LocatorError::NotFound)?;
        let current_version = self.records[current as usize].version;
        let staged = indices
            .iter()
            .filter(|&&i| {
                let r = &self.records[i as usize];
                r.version > current_version && r.effective_time.is_some_and(|t| t > now)
            })
            .max_by_key(|&&i| self.records[i as usize].version)
            .copied();
        let head = self.signed_head(home);
        let record = self.proved(current, req, &head)?;
        let staged = match staged {
            Some(i) => Some(self.proved(i, req, &head)?),
            None => None,
        };
        Ok(LocatorGetResponse {
            record,
            head,
            staged,
        })
    }

    /// The record at leaf `index` with field 9 filled in against the
    /// current head.
    fn proved(
        &self,
        index: u64,
        req: &LocatorGetRequest,
        head: &SignedHead,
    ) -> Result<LocatorRecord, LocatorError> {
        let mut record = self.records[index as usize].clone();
        let size = head.head.size;
        if !req.include_proof {
            record.kt_proof = log_proof(size, &head.sig);
            return Ok(record);
        }
        let path = self
            .log
            .inclusion_path(index, size)
            .map_err(|e| LocatorError::Invalid(e.to_string()))?;
        let consistency = match req.known_size {
            Some(m) if m > 0 && m < size => encode_consistency(
                m,
                &self
                    .log
                    .consistency_path(m, size)
                    .map_err(|e| LocatorError::Malformed(e.to_string()))?,
            ),
            Some(m) if m > size => {
                return Err(LocatorError::Malformed(
                    "the known tree size is ahead of this log".into(),
                ));
            }
            _ => Vec::new(),
        };
        record.kt_proof = KtProof {
            tree_size: size,
            inclusion: encode_inclusion(index, &path),
            consistency,
            vrf_output: kt_label(&record.account_id).to_vec(),
            // The operator is its own single witness (f = 0).
            witness_sigs: vec![head.sig.clone()],
            vrf_proof: Vec::new(),
        };
        Ok(record)
    }

    fn signed_head(&self, home: &RootSecretKey) -> SignedHead {
        let head: KtHead = self.log.head();
        let sig = root_sign(home, &head.encode().unwrap_or_default());
        SignedHead { head, sig }
    }
}

/// The proof shape of a record not yet in the log: the placeholder
/// pamp pins (`kt-proof`'s witness list is `[1* bytes]`, so it holds
/// one empty entry). The home signs the head itself, so the merged
/// record carries the home's own signature as its single witness.
fn log_proof(size: u64, head_sig: &[u8]) -> KtProof {
    KtProof {
        tree_size: size,
        inclusion: Vec::new(),
        consistency: Vec::new(),
        vrf_output: Vec::new(),
        witness_sigs: vec![head_sig.to_vec()],
        vrf_proof: Vec::new(),
    }
}

/// Reads `locator-resolve-request` field 1.
pub fn resolve_token(v: &Value) -> Result<[u8; 32], LocatorError> {
    let token = v
        .map_get(&Value::Uint(1))
        .and_then(|t| match t {
            Value::Bytes(b) => <[u8; 32]>::try_from(b.as_slice()).ok(),
            _ => None,
        })
        .ok_or_else(|| LocatorError::Malformed("field 1 must be a 32-byte token".into()))?;
    Ok(token)
}

/// Reads `locator-publish-request` field 1.
pub fn publish_record(v: &Value) -> Result<LocatorRecord, LocatorError> {
    let r = v
        .map_get(&Value::Uint(1))
        .ok_or_else(|| LocatorError::Malformed("field 1 must be a locator record".into()))?;
    LocatorRecord::from_value(r).map_err(|e| LocatorError::Malformed(e.to_string()))
}
