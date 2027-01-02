// policy.rs — convert a descriptor into the app's simplified policy model:
// classify spend paths (primary vs recovery), extract timelocks + signers.

use super::descriptor::ParsedDescriptor;
use super::miniscript::policy::{Liftable, Semantic};
use super::miniscript::{Descriptor, DescriptorPublicKey, ForEachKey};
use super::{Error, PolicySigner, RegisteredPolicy, Result, SpendPath, SpendPathKind};

type Sem = Semantic<DescriptorPublicKey>;

/// Analyze the spend paths of a (possibly multipath) descriptor.
pub fn analyze_paths(desc: &Descriptor<DescriptorPublicKey>) -> Result<Vec<SpendPath>> {
    // Lift the receive-path (index 0) single descriptor to a semantic policy.
    let singles = desc
        .clone()
        .into_single_descriptors()
        .map_err(|e| Error::Parse(format!("multipath split: {e}")))?;
    let first = singles
        .first()
        .ok_or_else(|| Error::Parse("descriptor produced no paths".into()))?;
    let policy = first
        .lift()
        .map_err(|e| Error::Parse(format!("lift to policy: {e}")))?;

    // Flatten the OR-disjunction tree into individual spend branches. A
    // decaying policy nests its recovery tiers (`or_d(primary, or_d(rec1,
    // rec2))` lifts to nested `Thresh(1, …)`), so we recurse rather than only
    // splitting the top level.
    let mut branches: Vec<&Sem> = Vec::new();
    collect_branches(&policy, &mut branches);
    let paths = branches
        .iter()
        .map(|b| analyze_branch(b))
        .collect::<Result<Vec<SpendPath>>>()?;
    if paths.is_empty() {
        return Err(Error::Unsupported("no spendable paths found".into()));
    }
    Ok(paths)
}

/// Recursively flatten OR nodes (`Thresh(1, n>1)`) into separate spend
/// branches, while keeping a 1-of-n key multisig (a `Thresh(1, n)` whose
/// children are all bare keys) as a single branch.
fn collect_branches<'a>(sem: &'a Sem, out: &mut Vec<&'a Sem>) {
    if let Semantic::Thresh(t) = sem {
        let is_or = t.k() == 1 && t.n() > 1;
        let all_keys = t.iter().all(|c| matches!(c.as_ref(), Semantic::Key(_)));
        if is_or && !all_keys {
            for sub in t.iter() {
                collect_branches(sub.as_ref(), out);
            }
            return;
        }
    }
    out.push(sem);
}

/// Every condition on a spend path must be one the approval screen can state: keys,
/// or one k-of-n of keys, plus at most one timelock counted in blocks. Anything else
/// is refused, because a condition that is dropped here is neither shown to the user
/// nor held back from auto-signing.
fn analyze_branch(sem: &Sem) -> Result<SpendPath> {
    let refuse = |why: &str| Err(Error::Unsupported(why.into()));
    let mut conditions: Vec<&Sem> = Vec::new();
    collect_conditions(sem, &mut conditions);

    let mut keys: Vec<&Sem> = Vec::new();
    let mut multisig: Option<(usize, Vec<&Sem>)> = None;
    let mut older: Option<u32> = None;
    for condition in conditions {
        match condition {
            Semantic::Key(_) => keys.push(condition),
            Semantic::Thresh(t)
                if multisig.is_none()
                    && t.iter().all(|c| matches!(c.as_ref(), Semantic::Key(_))) =>
            {
                multisig = Some((t.k(), t.iter().map(|c| c.as_ref()).collect()));
            }
            Semantic::After(_) => return refuse("absolute timelocks (after) are not supported"),
            Semantic::Older(n) if !n.is_height_locked() => {
                return refuse("time-based relative timelocks are not supported; use a block count")
            }
            Semantic::Older(n) if older.is_none() => older = Some(n.to_consensus_u32()),
            _ => return refuse("it has a spending condition that Passport can't show"),
        }
    }
    let (threshold, keys) = match multisig {
        None if !keys.is_empty() => (keys.len(), keys),
        Some(multisig) if keys.is_empty() => multisig,
        _ => return refuse("it has a spending condition that Passport can't show"),
    };

    Ok(SpendPath {
        kind: if older.is_some() {
            SpendPathKind::Recovery
        } else {
            SpendPathKind::Primary
        },
        threshold,
        total_keys: keys.len(),
        relative_timelock_blocks: older,
        signer_fingerprints: keys.iter().flat_map(|k| collect_keys(k)).collect(),
    })
}

/// Flatten AND nodes (`Thresh(n, n)`) into the conditions that must all hold.
fn collect_conditions<'a>(sem: &'a Sem, out: &mut Vec<&'a Sem>) {
    match sem {
        Semantic::Thresh(t) if t.k() == t.n() => {
            for sub in t.iter() {
                collect_conditions(sub.as_ref(), out);
            }
        }
        _ => out.push(sem),
    }
}

/// Why a registered descriptor can't be handled, if it can't. Checked at signing too,
/// for wallets registered before such descriptors were refused.
pub fn unsupported_policy(descriptor_text: &str) -> Option<String> {
    let parsed = match super::descriptor::import(descriptor_text) {
        Ok(p) => p,
        Err(e) => return Some(format!("{e}")),
    };
    match analyze_paths(&parsed.descriptor) {
        Ok(_) => None,
        Err(e) => Some(format!("{e}")),
    }
}

fn find_older(sem: &Sem) -> Option<u32> {
    match sem {
        Semantic::Older(n) => Some(n.to_consensus_u32()),
        Semantic::Thresh(t) => t.iter().find_map(|c| find_older(c.as_ref())),
        _ => None,
    }
}

fn collect_keys(sem: &Sem) -> Vec<String> {
    match sem {
        Semantic::Key(pk) => vec![pk.master_fingerprint().to_string()],
        Semantic::Thresh(t) => t.iter().flat_map(|c| collect_keys(c.as_ref())).collect(),
        _ => vec![],
    }
}

/// Nunchuk Platform Keys the device recognises, pinned by master fingerprint AND
/// full xpub (a fingerprint alone can be claimed by any key). The testnet key was
/// identical across separate wallets created with nunchuk-cli. Mainnet's isn't
/// known yet, so a mainnet platform-shaped wallet is refused until it's pinned
/// here (SFT-8185).
pub const NUNCHUK_PLATFORM_KEYS: &[(&str, &str)] = &[(
    "ecfed4c1",
    "tpubDEq5UeAAAPSFSDxk7tfMQ6uoegUrp8WNY5WpZCPtoj1kw3M23t1M9z12d4fkhre2PdHqHfzU3SfvHeYozY1SUEAASvzJ9qcPuxfwcpD3NZC",
)];

/// Is this key the pinned Nunchuk Platform Key?
pub fn is_pinned_platform_key(k: &DescriptorPublicKey) -> bool {
    let fp = k.master_fingerprint().to_string();
    let text = k.to_string();
    NUNCHUK_PLATFORM_KEYS
        .iter()
        .any(|(pfp, xpub)| fp == *pfp && text.contains(xpub))
}

/// Same check on a stored signer row (fingerprint + key string).
pub fn is_pinned_platform_signer(s: &PolicySigner) -> bool {
    NUNCHUK_PLATFORM_KEYS
        .iter()
        .any(|(pfp, xpub)| s.fingerprint == *pfp && s.xpub.contains(xpub))
}

/// Could this policy be satisfied using only the keys `avail` accepts? Timelocks
/// and hashlocks count as satisfiable (worst case: the holder waits, or knows the
/// preimage), so the answer is about keys alone.
fn can_satisfy(sem: &Sem, avail: &dyn Fn(&DescriptorPublicKey) -> bool) -> bool {
    match sem {
        Semantic::Unsatisfiable => false,
        Semantic::Trivial => true,
        Semantic::Key(k) => avail(k),
        Semantic::After(_)
        | Semantic::Older(_)
        | Semantic::Sha256(_)
        | Semantic::Hash256(_)
        | Semantic::Ripemd160(_)
        | Semantic::Hash160(_) => true,
        Semantic::Thresh(t) => {
            t.iter().filter(|c| can_satisfy(c.as_ref(), avail)).count() >= t.k()
        }
    }
}

fn all_keys<'a>(sem: &'a Sem, out: &mut Vec<&'a DescriptorPublicKey>) {
    match sem {
        Semantic::Key(k) => out.push(k),
        Semantic::Thresh(t) => t.iter().for_each(|c| all_keys(c.as_ref(), out)),
        _ => {}
    }
}

/// Why this policy can't be presented as Passport-co-signed, if it can't
/// (SFT-8185). `is_passport` must identify Passport's key by its real xpub, not
/// just its fingerprint.
///
/// * No spend path may be satisfiable by the external keys without Passport,
///   except through the pinned Nunchuk Platform Key, whose server enforces its
///   own limit.
/// * Every timelocked (recovery) path must be Passport's key alone.
pub fn spend_policy_violation(
    desc: &Descriptor<DescriptorPublicKey>,
    is_passport: &dyn Fn(&DescriptorPublicKey) -> bool,
) -> Result<Option<String>> {
    let singles = desc
        .clone()
        .into_single_descriptors()
        .map_err(|e| Error::Parse(format!("multipath split: {e}")))?;
    let first = singles
        .first()
        .ok_or_else(|| Error::Parse("descriptor produced no paths".into()))?;
    let policy = first
        .lift()
        .map_err(|e| Error::Parse(format!("lift to policy: {e}")))?;

    // Two different keys behind one 4-byte fingerprint would be counted, labelled
    // and deduplicated as a single signer, e.g. an agent key carrying the Platform
    // Key's fingerprint (SFT-8800). Only Passport's own accounts may share one.
    let mut by_fp: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut shared_fp: Option<String> = None;
    desc.for_each_key(|k| {
        if !is_passport(k) {
            let fp = k.master_fingerprint().to_string();
            let id = base_key_id(k);
            let ids = by_fp.entry(fp.clone()).or_default();
            if !ids.contains(&id) {
                ids.push(id);
            }
            if ids.len() > 1 {
                shared_fp = Some(fp);
            }
        }
        true
    });
    if let Some(fp) = shared_fp {
        return Ok(Some(format!(
            "two different keys share the fingerprint {fp}"
        )));
    }

    let agent_only = |k: &DescriptorPublicKey| !is_passport(k) && !is_pinned_platform_key(k);
    if can_satisfy(&policy, &agent_only) {
        return Ok(Some(
            "the external keys can spend from this wallet without Passport".into(),
        ));
    }

    let mut branches: Vec<&Sem> = Vec::new();
    collect_branches(&policy, &mut branches);
    for b in branches {
        if find_older(b).is_some() {
            let mut keys = Vec::new();
            all_keys(b, &mut keys);
            if keys.is_empty() || keys.iter().any(|k| !is_passport(k)) {
                return Ok(Some(
                    "a recovery path must be Passport's key alone".into(),
                ));
            }
        }
    }
    Ok(None)
}

/// The key itself, without its origin or derivation suffix, so one xpub used on
/// several paths (`<0;1>`, `<2;3>`) is one key.
fn base_key_id(k: &DescriptorPublicKey) -> String {
    match k {
        DescriptorPublicKey::XPub(x) => x.xkey.to_string(),
        DescriptorPublicKey::MultiXPub(x) => x.xkey.to_string(),
        DescriptorPublicKey::Single(_) => k.to_string(),
    }
}

/// The same identity for a stored signer row: its key text without the
/// `[origin]` prefix or the derivation suffix.
pub fn signer_key_id(s: &PolicySigner) -> &str {
    let k = s.xpub.as_str();
    let k = k.find(']').map_or(k, |i| &k[i + 1..]);
    k.split('/').next().unwrap_or(k)
}

/// All signers in the descriptor, flagged for Passport ownership.
pub fn signers(
    desc: &Descriptor<DescriptorPublicKey>,
    passport_fp: super::bitcoin::bip32::Fingerprint,
) -> Vec<PolicySigner> {
    let mut out = Vec::new();
    desc.for_each_key(|k| {
        let fp = k.master_fingerprint();
        let path = k
            .full_derivation_path()
            .map(|p| p.to_string())
            .unwrap_or_default();
        out.push(PolicySigner {
            fingerprint: fp.to_string(),
            derivation_path: path,
            xpub: k.to_string(),
            owned_by_passport: fp == passport_fp,
        });
        true
    });
    out
}

/// Build a RegisteredPolicy from a parsed descriptor.
pub fn build_registered_policy(
    id: impl Into<String>,
    name: impl Into<String>,
    network: impl Into<String>,
    parsed: &ParsedDescriptor,
    passport_fp: super::bitcoin::bip32::Fingerprint,
) -> Result<RegisteredPolicy> {
    let paths = analyze_paths(&parsed.descriptor)?;
    let signers = signers(&parsed.descriptor, passport_fp);
    Ok(RegisteredPolicy {
        id: id.into(),
        name: name.into(),
        network: network.into(),
        descriptor: parsed.canonical.clone(),
        descriptor_checksum: parsed.checksum.clone(),
        policy_fingerprint: parsed.checksum.clone(),
        signers,
        paths,
        archived: false,
    })
}
