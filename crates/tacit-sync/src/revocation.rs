//! Revocation rules.
//!
//! Every device keeps the set of [`SignedRevocation`] records it has verified and
//! gossips them to its trusted peers. Which of them take effect is a **pure function
//! of the record set** (plus each device's local trust-start floor), so devices that
//! hold the same records reach the same decision whatever order the records arrived
//! in. The rules:
//!
//! All "before/after" comparisons use **Lamport timestamps**, never wall clocks.
//! Every device keeps a persistent Lamport clock for trust events: issuing a record
//! or (re)starting to trust a peer ticks it, and verifying a received record merges
//! the record's timestamp into it (`clock = max(clock, ts)`). So if a device had
//! already seen a record when the user re-paired its target, the record's timestamp
//! is strictly below the new trust-start floor, whatever the devices' clocks say.
//! Concurrent events (the re-pairing device had not yet seen the record) are ordered
//! arbitrarily but deterministically by their numbers.
//!
//! 1. **Trust-start floor.** A record revoking `T` whose timestamp is below this
//!    device's trust-start floor for `T` is void. Re-pairing a revoked device therefore
//!    restores it, while records issued after the re-pairing still apply.
//! 2. **A revoked device cannot revoke.** A record signed by `S` at time `t` is void
//!    if `S` was itself revoked by an effective record issued strictly before `t`...
//! 3. **...except mutual revocation.** When evaluating `S -> T`, revocations of `S`
//!    signed by `T` are ignored. If `A` revokes `B` and `B` revokes `A`, both are
//!    revoked, regardless of timestamps or arrival order: neither device can be
//!    believed over the other, so both lose trust until the user re-pairs the one
//!    they still hold.
//! 4. **Local intent.** Records signed by this device always apply locally (the user
//!    asked to stop syncing with that device); rule 1 still voids them after a
//!    re-pairing.
//!
//! Timestamps are chosen by the signer. A device whose key is stolen can pick a low
//! timestamp, but rule 2 still voids it once it is below the earliest effective
//! revocation of the signer, and rule 1 voids it below the target's trust-start floor.
//!
//! [`SignedRevocation`]: tacit_transport::SignedRevocation

use std::collections::HashMap;

use tacit_core::PeerId;

/// The parts of a revocation record the rules look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEdge {
    /// Device that signed the revocation.
    pub signer: PeerId,
    /// Device the item is addressed to / that is revoked.
    pub target: PeerId,
    /// Lamport timestamp of the record.
    pub lamport: u64,
}

/// Which `edges` are effective, in input order.
///
/// `trust_start` returns the local trust-start floor of a peer (`0` if unknown);
/// `local` is this device (its own records are always effective, rule 4).
pub fn effective_edges(
    edges: &[RevocationEdge],
    trust_start: impl Fn(&PeerId) -> u64,
    local: &PeerId,
) -> Vec<bool> {
    // Evaluate in ascending issue time: an edge only depends on edges issued strictly
    // earlier, so every dependency is decided before it is needed.
    let mut order: Vec<usize> = (0..edges.len()).collect();
    order.sort_by_key(|&i| edges[i].lamport);
    let mut effective = vec![false; edges.len()];
    // signer -> issue times of the effective revocations of that signer, with
    // the revoking device (for the mutual exception).
    let mut revoked_at: HashMap<&PeerId, Vec<(u64, &PeerId)>> = HashMap::new();
    let mut idx = 0;
    while idx < order.len() {
        // Edges with the same timestamp do not depend on each other.
        let t = edges[order[idx]].lamport;
        let mut end = idx;
        while end < order.len() && edges[order[end]].lamport == t {
            end += 1;
        }
        let mut decided = Vec::new();
        for &i in &order[idx..end] {
            let e = &edges[i];
            if e.lamport < trust_start(&e.target) {
                continue; // rule 1
            }
            let signer_revoked_before = revoked_at
                .get(&e.signer)
                .is_some_and(|v| v.iter().any(|(at, by)| *at < e.lamport && *by != &e.target));
            if e.signer == *local || !signer_revoked_before {
                decided.push(i);
            }
        }
        for i in decided {
            effective[i] = true;
            let e = &edges[i];
            revoked_at
                .entry(&e.target)
                .or_default()
                .push((e.lamport, &e.signer));
        }
        idx = end;
    }
    effective
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> PeerId {
        PeerId::new(s)
    }
    fn e(s: &str, t: &str, at: u64) -> RevocationEdge {
        RevocationEdge {
            signer: p(s),
            target: p(t),
            lamport: at,
        }
    }
    fn revoked(edges: &[RevocationEdge], floor: &[(&str, u64)], local: &str) -> Vec<String> {
        let floor: HashMap<PeerId, u64> = floor.iter().map(|(k, v)| (p(k), *v)).collect();
        let eff = effective_edges(edges, |x| floor.get(x).copied().unwrap_or(0), &p(local));
        let mut out: Vec<String> = edges
            .iter()
            .zip(eff)
            .filter(|(_, ok)| *ok)
            .map(|(e, _)| e.target.as_str().to_string())
            .collect();
        out.sort();
        out.dedup();
        out
    }

    fn permutations(v: &[RevocationEdge]) -> Vec<Vec<RevocationEdge>> {
        if v.len() <= 1 {
            return vec![v.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..v.len() {
            let mut rest = v.to_vec();
            let x = rest.remove(i);
            for mut p in permutations(&rest) {
                p.insert(0, x.clone());
                out.push(p);
            }
        }
        out
    }

    #[test]
    fn single_revocation_applies() {
        assert_eq!(revoked(&[e("a", "x", 10)], &[], "c"), vec!["x"]);
    }

    #[test]
    fn mutual_revocation_revokes_both_whatever_the_timestamps() {
        for (ta, tb) in [(5, 10), (10, 5), (7, 7)] {
            let edges = [e("a", "b", ta), e("b", "a", tb)];
            for perm in permutations(&edges) {
                assert_eq!(revoked(&perm, &[], "c"), vec!["a", "b"], "{perm:?}");
            }
        }
    }

    #[test]
    fn revoked_device_cannot_revoke_later() {
        // a revokes b at 5; b (stolen) then revokes c at 10: void.
        let edges = [e("a", "b", 5), e("b", "c", 10)];
        for perm in permutations(&edges) {
            assert_eq!(revoked(&perm, &[], "d"), vec!["b"]);
        }
    }

    #[test]
    fn revocation_issued_while_signer_was_trusted_stands() {
        // b revoked c at 3, before a revoked b at 5: both stand.
        let edges = [e("b", "c", 3), e("a", "b", 5)];
        assert_eq!(revoked(&edges, &[], "d"), vec!["b", "c"]);
    }

    #[test]
    fn trust_start_floor_voids_older_records() {
        // x was re-paired at 100: the revocation from 50 no longer applies, a newer one does.
        assert!(revoked(&[e("a", "x", 50)], &[("x", 100)], "c").is_empty());
        assert_eq!(revoked(&[e("a", "x", 150)], &[("x", 100)], "c"), vec!["x"]);
    }

    #[test]
    fn void_revocation_does_not_disable_its_target() {
        // b's revocation of c is void (b revoked earlier), so c's later revocation
        // of d stands.
        let edges = [e("a", "b", 1), e("b", "c", 2), e("c", "d", 3)];
        assert_eq!(revoked(&edges, &[], "z"), vec!["b", "d"]);
    }

    #[test]
    fn local_records_always_apply_locally() {
        // a was revoked by x at 1; elsewhere a's later revocation of y is void, but on
        // a itself it applies.
        let edges = [e("x", "a", 1), e("a", "y", 2)];
        assert_eq!(revoked(&edges, &[], "z"), vec!["a"]);
        assert_eq!(revoked(&edges, &[], "a"), vec!["a", "y"]);
        // ...unless y was re-paired afterwards.
        assert_eq!(revoked(&edges, &[("y", 3)], "a"), vec!["a"]);
    }

    #[test]
    fn decision_is_independent_of_arrival_order() {
        let edges = [
            e("a", "b", 4),
            e("b", "a", 9),
            e("b", "c", 2),
            e("c", "d", 6),
            e("d", "c", 6),
        ];
        let expected = revoked(&edges, &[("c", 1)], "z");
        for perm in permutations(&edges) {
            assert_eq!(revoked(&perm, &[("c", 1)], "z"), expected);
        }
    }
}
