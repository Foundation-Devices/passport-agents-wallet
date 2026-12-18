// SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
// SPDX-License-Identifier: GPL-3.0-or-later

//! history.rs — append-only spend ledger.
//!
//! Powers two things:
//!  1. **Velocity caps** — sum of outflow inside a rolling time window.
//!  2. **Activity log** — the user's audit trail of every autonomous/approved sign.
//!
//! Security rule (see plan, "Velocity enforcement & the clock problem"): the debit
//! is recorded *before* the signature is released, so a power-cycle after signing
//! cannot erase the debit and reset the budget. Records carry the *signed* outflow
//! (payment + fee), not the confirmed amount — the device has no chain view.

use serde::{Deserialize, Serialize};

/// Whether a spend was auto-signed within policy or required a physical approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignKind {
    /// Under policy — Prime signed with no human interaction (2-of-2 / sovereign).
    Auto,
    /// Over a cap — the user physically approved it on the device.
    Approved,
    /// Signed by the agent + Nunchuk Platform Key (Prime not involved); reported to
    /// Prime by the agent so it shows in the ledger. The "without you" everyday lane.
    External,
    /// A spend that surfaced for approval and the user DECLINED (or deferred) on the
    /// device. Nothing was signed. Recorded for the audit trail — "the agent tried
    /// this and I said no" — and excluded from the velocity budget (no funds moved).
    Declined,
}

/// Most host-reported `External` rows kept in the ledger (oldest dropped first).
pub const MAX_EXTERNAL_RECORDS: usize = 256;

/// One entry in the ledger: a single signed transaction.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendRecord {
    /// Wall-clock at signing, seconds since epoch. `0` when no trusted clock was
    /// available (the record is then counted conservatively in every window).
    pub unix_time: u64,
    /// Net outflow that left the wallet's control: payment + miner fee, in sats.
    pub amount_sats: u64,
    /// Primary destination address (for the activity log; display only).
    pub dest: String,
    /// Auto-signed within policy, or physically approved.
    pub kind: SignKind,
    /// The unsigned-tx txid at signing time (identifies the record).
    pub txid: String,
    /// Which registered wallet this spend was for (display name). Lets the activity
    /// log disambiguate when several wallets are enrolled. Empty for older records
    /// and for agent-reported spends that don't name a wallet.
    #[serde(default)]
    pub wallet: String,
    /// Stable wallet id (descriptor checksum) this spend was for. Drives per-wallet
    /// velocity budgets (a name can be renamed; the checksum can't). Empty for
    /// older records and agent-reported spends; those fall outside per-wallet sums.
    #[serde(default)]
    pub wallet_id: String,
}

/// The on-device spend ledger. Persisted to `history.json` in app data.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpendHistory {
    pub records: Vec<SpendRecord>,
    /// Index into `records` marking the start of the current power-on session.
    /// Set to `records.len()` at boot. Powers the clock-free session cap.
    #[serde(default)]
    pub session_start: usize,
}

impl SpendHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark the start of a power-on session (call at boot, after load).
    pub fn begin_session(&mut self) {
        self.session_start = self.records.len();
    }

    /// Was this record signed by the device itself (and so counts toward the caps)?
    fn device_signed(r: &SpendRecord) -> bool {
        matches!(r.kind, SignKind::Auto | SignKind::Approved)
    }

    /// Drop duplicate-txid records, repairing ledgers written before idempotent
    /// signing landed. Order-preserving. Where the device signed a txid, its own
    /// record wins over any host-logged `External` row for it (SFT-8638): keeping
    /// the first-seen row would let a host pre-log a txid and erase the device's
    /// debit on the next boot. Otherwise the first record per txid is kept.
    pub fn dedup_by_txid(&mut self) {
        let device_txids: std::collections::HashSet<String> = self
            .records
            .iter()
            .filter(|r| Self::device_signed(r))
            .map(|r| r.txid.clone())
            .collect();
        let mut seen = std::collections::HashSet::new();
        self.retain_records(|r| {
            // Never dedup Declined rows: an attempt can be declined once and later
            // (re-pushed) approved, and BOTH belong in the audit trail despite sharing
            // the unsigned-tx txid. Only the signed kinds are deduped.
            if matches!(r.kind, SignKind::Declined) {
                return true;
            }
            if matches!(r.kind, SignKind::External) && device_txids.contains(&r.txid) {
                return false;
            }
            seen.insert(r.txid.clone())
        });
    }

    /// `Vec::retain` that keeps `session_start` pointing at the same record, so
    /// dropping an earlier row never pulls a this-session debit out of the session
    /// sum.
    fn retain_records(&mut self, mut keep: impl FnMut(&SpendRecord) -> bool) {
        let mut idx = 0usize;
        let mut removed_before_session = 0usize;
        let session_start = self.session_start;
        self.records.retain(|r| {
            let k = keep(r);
            if !k && idx < session_start {
                removed_before_session += 1;
            }
            idx += 1;
            k
        });
        self.session_start = session_start.saturating_sub(removed_before_session);
    }

    /// Append a record. The caller MUST persist before releasing the signature.
    /// A device-signed record replaces any host-logged `External` row for the same
    /// txid, so the debit is never shadowed by an unverified report (SFT-8638).
    ///
    /// Host-reported `External` rows are display-only, so only the newest
    /// `MAX_EXTERNAL_RECORDS` are kept: a host can't grow the ledger past the
    /// persistence cap with reports alone (SFT-8800).
    pub fn record(&mut self, r: SpendRecord) {
        if Self::device_signed(&r) {
            let txid = r.txid.clone();
            self.retain_records(|x| !(matches!(x.kind, SignKind::External) && x.txid == txid));
        }
        let external = matches!(r.kind, SignKind::External);
        self.records.push(r);
        if external {
            let count = self
                .records
                .iter()
                .filter(|x| matches!(x.kind, SignKind::External))
                .count();
            let mut excess = count.saturating_sub(MAX_EXTERNAL_RECORDS);
            if excess > 0 {
                self.retain_records(|x| {
                    if excess > 0 && matches!(x.kind, SignKind::External) {
                        excess -= 1;
                        return false;
                    }
                    true
                });
            }
        }
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Does this record count toward the ENFORCEMENT caps? `External` (agent +
    /// Platform Key, self-reported over the wire with no device signature) does
    /// NOT: it's unverified and the 2-of-3 external lane is enforced server-side by
    /// Nunchuk, so counting it would let a host pollute Prime's budget. It still
    /// shows in the activity log (display), just not in the cap math.
    fn enforced(r: &SpendRecord) -> bool {
        // External (unverified, server-enforced) and Declined (nothing signed) are
        // audit-log entries only; they never count toward the enforcement caps.
        !matches!(r.kind, SignKind::External | SignKind::Declined)
    }

    /// Total enforced outflow ever recorded (clock-free; powers the lifetime cap).
    pub fn total(&self) -> u64 {
        self.records
            .iter()
            .filter(|r| Self::enforced(r))
            .map(|r| r.amount_sats)
            .sum()
    }

    /// Enforced outflow recorded in the current power-on session (clock-free;
    /// powers the session cap — holds even if the clock is spoofed).
    pub fn spent_this_session(&self) -> u64 {
        self.records
            .iter()
            .skip(self.session_start.min(self.records.len()))
            .filter(|r| Self::enforced(r))
            .map(|r| r.amount_sats)
            .sum()
    }

    /// Enforced outflow recorded inside `[now - window_secs, now]`. Records with an
    /// unknown clock (`unix_time == 0`) are counted unconditionally — the
    /// conservative (safe) direction: an attacker who suppresses timestamps cannot
    /// also hide the spend from the window total.
    pub fn spent_in_window(&self, now: u64, window_secs: u64) -> u64 {
        let cutoff = now.saturating_sub(window_secs);
        self.records
            .iter()
            .filter(|r| Self::enforced(r))
            .filter(|r| r.unix_time == 0 || r.unix_time >= cutoff)
            .map(|r| r.amount_sats)
            .sum()
    }

    /// The most recent `n` records, newest first (for the activity screen).
    pub fn recent(&self, n: usize) -> Vec<&SpendRecord> {
        self.records.iter().rev().take(n).collect()
    }

    /// Whether a txid is already in the ledger (full scan — used to dedupe
    /// agent-reported `Log` spends regardless of how old the prior row is).
    pub fn has_txid(&self, txid: &str) -> bool {
        self.records.iter().any(|r| r.txid == txid)
    }

    /// A view of this ledger containing only records for `wallet_id`, with the
    /// session boundary re-mapped into the filtered vector. Passing this to the
    /// gate gives a PER-WALLET velocity budget with zero changes to the gate: a
    /// runaway agent on one wallet can't consume another wallet's budget. The
    /// session cap stays meaningful because `session_start` is recomputed as the
    /// count of this wallet's records that predate the global session boundary.
    pub fn for_wallet(&self, wallet_id: &str) -> SpendHistory {
        let mut records = Vec::new();
        let mut session_start = 0usize;
        for (i, r) in self.records.iter().enumerate() {
            if r.wallet_id != wallet_id {
                continue;
            }
            if i < self.session_start {
                session_start += 1;
            }
            records.push(r.clone());
        }
        SpendHistory {
            records,
            session_start,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(t: u64, amt: u64, kind: SignKind) -> SpendRecord {
        SpendRecord {
            unix_time: t,
            amount_sats: amt,
            dest: "tb1qdest".into(),
            kind,
            txid: format!("tx{t}"),
            wallet: String::new(),
            wallet_id: String::new(),
        }
    }

    #[test]
    fn total_and_lifetime() {
        let mut h = SpendHistory::new();
        h.record(rec(100, 10_000, SignKind::Auto));
        h.record(rec(200, 5_000, SignKind::Approved));
        assert_eq!(h.total(), 15_000);
        assert_eq!(h.len(), 2);
    }

    #[test]
    fn session_is_clock_free() {
        let mut h = SpendHistory::new();
        h.record(rec(0, 10_000, SignKind::Auto)); // pre-existing
        h.begin_session(); // session starts here
        assert_eq!(h.spent_this_session(), 0);
        h.record(rec(0, 7_000, SignKind::Auto));
        h.record(rec(0, 3_000, SignKind::Auto));
        assert_eq!(h.spent_this_session(), 10_000);
        // Lifetime still counts everything.
        assert_eq!(h.total(), 20_000);
    }

    #[test]
    fn rolling_window_excludes_old() {
        let mut h = SpendHistory::new();
        h.record(rec(1_000, 50_000, SignKind::Auto)); // old
        h.record(rec(90_000, 8_000, SignKind::Auto)); // within last day of now=100_000
        let day = 86_400;
        assert_eq!(h.spent_in_window(100_000, day), 8_000);
        // A week window catches both.
        assert_eq!(h.spent_in_window(100_000, 604_800), 58_000);
    }

    #[test]
    fn unknown_clock_records_count_conservatively() {
        let mut h = SpendHistory::new();
        h.record(rec(0, 12_000, SignKind::Auto)); // clock unknown
                                                  // Even with a tiny window, the no-clock record is counted.
        assert_eq!(h.spent_in_window(1_000_000, 60), 12_000);
    }

    fn rec_w(t: u64, amt: u64, kind: SignKind, wid: &str) -> SpendRecord {
        SpendRecord {
            unix_time: t,
            amount_sats: amt,
            dest: "d".into(),
            kind,
            txid: format!("tx{t}"),
            wallet: String::new(),
            wallet_id: wid.into(),
        }
    }

    // External (agent + Platform Key, self-reported) must NOT count toward the
    // enforcement caps, or a host could pollute Prime's budget.
    #[test]
    fn external_excluded_from_enforcement_sums() {
        let mut h = SpendHistory::new();
        h.record(rec(100, 50_000, SignKind::Auto));
        h.record(rec(200, 70_000, SignKind::External));
        assert_eq!(h.total(), 50_000, "External not counted in lifetime");
        // now=300 so both records (t=100, t=200) fall inside the window.
        assert_eq!(
            h.spent_in_window(300, 604_800),
            50_000,
            "External not in window"
        );
    }

    // Declined (the user said no) is audit-only: never in the enforcement caps.
    #[test]
    fn declined_excluded_from_enforcement_sums() {
        let mut h = SpendHistory::new();
        h.record(rec(100, 50_000, SignKind::Auto));
        h.record(rec(200, 90_000, SignKind::Declined));
        assert_eq!(h.total(), 50_000, "Declined not counted");
    }

    // A declined attempt and a later-approved spend can share the unsigned-tx txid;
    // dedup must keep BOTH (the decline is part of the audit trail).
    #[test]
    fn dedup_keeps_declined_alongside_signed_same_txid() {
        let mut h = SpendHistory::new();
        h.record(rec_w(1, 10, SignKind::Declined, ""));
        let mut signed = rec_w(2, 10, SignKind::Approved, "");
        signed.txid = "tx1".into(); // same txid as the declined record
        h.record(signed);
        h.dedup_by_txid();
        assert_eq!(
            h.len(),
            2,
            "declined + approved with the same txid both survive"
        );
    }

    // Per-wallet view: only this wallet's records, with the session boundary
    // re-mapped so the session cap stays per-wallet.
    #[test]
    fn for_wallet_filters_and_keeps_session() {
        let mut h = SpendHistory::new();
        h.record(rec_w(1, 10_000, SignKind::Auto, "A"));
        h.record(rec_w(2, 20_000, SignKind::Auto, "B"));
        h.begin_session(); // session starts after the first two records
        h.record(rec_w(3, 5_000, SignKind::Auto, "A"));
        let a = h.for_wallet("A");
        assert_eq!(a.total(), 15_000, "both A records");
        assert_eq!(
            a.spent_this_session(),
            5_000,
            "only the post-session A record"
        );
        let b = h.for_wallet("B");
        assert_eq!(b.total(), 20_000);
        assert_eq!(
            b.spent_this_session(),
            0,
            "B's only spend predates the session"
        );
    }

    #[test]
    fn recent_is_newest_first() {
        let mut h = SpendHistory::new();
        h.record(rec(1, 1, SignKind::Auto));
        h.record(rec(2, 2, SignKind::Auto));
        h.record(rec(3, 3, SignKind::Auto));
        let r = h.recent(2);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].txid, "tx3");
        assert_eq!(r[1].txid, "tx2");
    }

    fn rec_tx(txid: &str, amt: u64, kind: SignKind) -> SpendRecord {
        SpendRecord {
            unix_time: 0,
            amount_sats: amt,
            dest: "tb1qdest".into(),
            kind,
            txid: txid.into(),
            wallet: String::new(),
            wallet_id: String::new(),
        }
    }

    /// SFT-8638: a host pre-logs txid T as External, then the device signs T.
    /// The device's debit must survive both recording and a reboot's dedup.
    #[test]
    fn host_logged_external_cannot_erase_device_debit() {
        let mut h = SpendHistory::new();
        h.record(rec_tx("T", 2_000_000, SignKind::External));
        assert_eq!(h.total(), 0, "External never counts");
        h.record(rec_tx("T", 2_000_000, SignKind::Auto));
        assert_eq!(h.total(), 2_000_000);
        assert_eq!(h.len(), 1, "device record replaces the External row");

        // Reboot: reload + dedup must keep the debit.
        h.dedup_by_txid();
        h.begin_session();
        assert_eq!(h.total(), 2_000_000);
    }

    /// Ledgers written before the fix can hold [External T, Auto T]; dedup at boot
    /// must keep the device's row, not the first-seen one.
    #[test]
    fn dedup_prefers_device_signed_over_external() {
        let mut h = SpendHistory::new();
        h.records.push(rec_tx("T", 2_000_000, SignKind::External));
        h.records.push(rec_tx("T", 2_000_000, SignKind::Approved));
        h.records.push(rec_tx("U", 500, SignKind::External)); // unrelated external stays
        h.records.push(rec_tx("T", 0, SignKind::Declined)); // audit rows stay
        h.dedup_by_txid();
        assert_eq!(h.total(), 2_000_000);
        assert!(h
            .records
            .iter()
            .all(|r| !(r.txid == "T" && matches!(r.kind, SignKind::External))));
        assert!(h.records.iter().any(|r| r.txid == "U"));
        assert!(h.records.iter().any(|r| matches!(r.kind, SignKind::Declined)));
    }

    /// Plain duplicates of the same kind still collapse to the first record.
    #[test]
    fn dedup_still_drops_plain_duplicates() {
        let mut h = SpendHistory::new();
        h.records.push(rec_tx("T", 1_000, SignKind::Auto));
        h.records.push(rec_tx("T", 1_000, SignKind::Auto));
        h.dedup_by_txid();
        assert_eq!(h.len(), 1);
        assert_eq!(h.total(), 1_000);
    }

    /// SFT-8800: host-reported rows are capped, oldest first, and dropping rows
    /// before the session boundary never shifts a this-session debit out of the
    /// session sum.
    #[test]
    fn external_rows_are_capped_and_session_stays_put() {
        let mut h = SpendHistory::new();
        h.record(rec_tx("E0", 1, SignKind::External));
        h.record(rec_tx("A0", 1_000, SignKind::Auto));
        h.begin_session();
        h.record(rec_tx("A1", 7_000, SignKind::Auto));
        for i in 1..=MAX_EXTERNAL_RECORDS {
            h.record(rec_tx(&format!("E{i}"), 1, SignKind::External));
        }
        let externals = h
            .records
            .iter()
            .filter(|r| matches!(r.kind, SignKind::External))
            .count();
        assert_eq!(externals, MAX_EXTERNAL_RECORDS);
        assert!(!h.has_txid("E0"), "oldest external row dropped");
        assert_eq!(h.spent_this_session(), 7_000, "session debit still counted");
        assert_eq!(h.total(), 8_000);
    }

    /// A device-signed row replacing a pre-session External row keeps the session.
    #[test]
    fn replacing_external_row_keeps_session_boundary() {
        let mut h = SpendHistory::new();
        h.record(rec_tx("T", 5, SignKind::External));
        h.record(rec_tx("A0", 1_000, SignKind::Auto));
        h.begin_session();
        h.record(rec_tx("A1", 2_000, SignKind::Auto));
        h.record(rec_tx("T", 3_000, SignKind::Auto));
        assert_eq!(h.spent_this_session(), 5_000);
    }
}
