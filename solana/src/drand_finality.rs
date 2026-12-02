#[cfg(feature = "drand-scale-fixture")]
use crate::epoch_voters;
#[cfg(feature = "drand-prepared")]
use crate::epoch_voters::PreparedVoters;
use solana_program::{
    entrypoint::ProgramResult, hash::hashv, program_error::ProgramError, pubkey::Pubkey,
};

#[cfg(feature = "drand-settlement-devnet")]
#[path = "drand_devnet_voters_1221.rs"]
mod next_voters;
#[cfg(feature = "drand-settlement-devnet")]
#[path = "drand_devnet_voters.rs"]
mod voters;

const INVALID: ProgramError = ProgramError::InvalidInstructionData;
const BLOCK_HEADER: usize = 41;
const MIN_BITMAP_BYTES: usize = 4;
const SIGNATURE_BYTES: usize = 96;
#[cfg(feature = "drand-settlement-devnet")]
const MAX_INLINE_ANCESTRY_BYTES: usize = 1_600;
const MAX_ANCESTOR_LINKS: u8 = 16;
#[cfg(feature = "drand-prepared")]
pub(crate) const MAX_STORED_ANCESTRY_BYTES: usize =
    1 + MAX_ANCESTOR_LINKS as usize * (45 + 11 * 20);
const MERKLE_NODE: &[u8] = b"\x01SOLANA_MERKLE_SHREDS_NODE";
const FULL_WITNESS_BYTES: usize = 837;
const COMPACT_WITNESS_BYTES: usize = 530;
const COMPACT_WITNESS_TAG: u8 = 0x80;
#[cfg(not(feature = "drand-settlement-mainnet"))]
const DOMAIN: &[u8] = b"longshot:drand:devnet-close:v1";
#[cfg(feature = "drand-settlement-mainnet")]
const DOMAIN: &[u8] = b"longshot:drand:mainnet-close:v1";
// A hard fork with a different shred version requires a fresh deployment.
#[cfg(feature = "drand-settlement-mainnet")]
const PREPARED_SHRED_VERSION: u16 = 50_093;
#[cfg(all(feature = "drand-prepared", not(feature = "drand-settlement-mainnet")))]
const PREPARED_SHRED_VERSION: u16 = 7_016;

pub(crate) struct Certificate<'a> {
    pub slot: u64,
    block: &'a [u8],
    notarize: Vote<'a>,
    finalize: Option<Vote<'a>>,
    wire: &'a [u8],
}

struct Vote<'a> {
    ranks: &'a [u8],
    signature: &'a [u8; SIGNATURE_BYTES],
}

trait VoterSet {
    fn len(&self) -> usize;
    fn total_stake(&self) -> u64;
    fn voter(&self, rank: usize) -> (u64, &[u8; 96]);
    #[cfg(target_os = "solana")]
    fn aggregate_key(&self) -> &[u8; 96];
}

#[cfg(feature = "drand-settlement-devnet")]
struct DevnetVoters {
    ranked: &'static [(u64, [u8; 96])],
    total: u64,
    shred_version: u16,
    #[cfg(target_os = "solana")]
    aggregate: &'static [u8; 96],
}

#[cfg(feature = "drand-settlement-devnet")]
impl DevnetVoters {
    fn for_slot(slot: u64) -> Result<Self, ProgramError> {
        match slot / voters::SLOTS_PER_EPOCH {
            voters::EPOCH => Ok(Self {
                ranked: &voters::VOTERS,
                total: voters::TOTAL_STAKE,
                shred_version: voters::SHRED_VERSION,
                #[cfg(target_os = "solana")]
                aggregate: &voters::AGGREGATE_KEY,
            }),
            next_voters::EPOCH => Ok(Self {
                ranked: &next_voters::VOTERS,
                total: next_voters::TOTAL_STAKE,
                shred_version: next_voters::SHRED_VERSION,
                #[cfg(target_os = "solana")]
                aggregate: &next_voters::AGGREGATE_KEY,
            }),
            _ => Err(INVALID),
        }
    }
}

#[cfg(feature = "drand-settlement-devnet")]
impl VoterSet for DevnetVoters {
    fn len(&self) -> usize {
        self.ranked.len()
    }
    fn total_stake(&self) -> u64 {
        self.total
    }
    fn voter(&self, rank: usize) -> (u64, &[u8; 96]) {
        let (stake, key) = &self.ranked[rank];
        (*stake, key)
    }
    #[cfg(target_os = "solana")]
    fn aggregate_key(&self) -> &[u8; 96] {
        self.aggregate
    }
}

#[cfg(feature = "drand-prepared")]
impl VoterSet for PreparedVoters<'_> {
    fn len(&self) -> usize {
        self.ranked.len()
    }
    fn total_stake(&self) -> u64 {
        self.total
    }
    fn voter(&self, rank: usize) -> (u64, &[u8; 96]) {
        let (stake, point) = self.ranked[rank].split_at(8);
        (
            u64::from_le_bytes(stake.try_into().unwrap()),
            point.try_into().unwrap(),
        )
    }
    #[cfg(target_os = "solana")]
    fn aggregate_key(&self) -> &[u8; 96] {
        self.aggregate
    }
}

#[cfg(feature = "drand-scale-fixture")]
pub(crate) fn scale_fixture(
    accounts: &[solana_program::account_info::AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [committee] = accounts else {
        return Err(INVALID);
    };
    let data = committee.try_borrow_data()?;
    let (header, rows) = data.split_at_checked(104).ok_or(INVALID)?;
    let (ranked, remainder) = rows.as_chunks::<104>();
    if !remainder.is_empty() || !(1..=2_000).contains(&ranked.len()) {
        return Err(INVALID);
    }
    let committee = PreparedVoters {
        total: u64::from_le_bytes(header[..8].try_into().unwrap()),
        aggregate: header[8..].try_into().unwrap(),
        ranked,
    };
    let (certificate, remaining) =
        Certificate::parse_votes(args, committee.len().div_ceil(8), committee.len())?;
    let (witnesses, trailing) = certificate.parse_witnesses(remaining)?;
    if !trailing.is_empty() {
        return Err(INVALID);
    }
    certificate.verify_votes(witnesses, voters::SHRED_VERSION, &committee)
}

#[cfg(feature = "drand-scale-fixture")]
pub(crate) fn prepared_votes_fixture(
    program: &Pubkey,
    accounts: &[solana_program::account_info::AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [cache] = accounts else {
        return Err(INVALID);
    };
    let bytes = cache.try_borrow_data()?;
    let ranked =
        epoch_voters::prepared(program, cache, &bytes, Certificate::slot_from_header(args)?)?;
    let (certificate, rest) = Certificate::parse_prepared(args, &ranked)?;
    let (witnesses, trailing) = certificate.parse_witnesses(rest)?;
    if !trailing.is_empty() {
        return Err(INVALID);
    }
    certificate.verify_prepared(witnesses, &ranked)
}

#[derive(Clone, Copy)]
enum Witness<'a> {
    Full(&'a [u8]),
    Compact(&'a [u8]),
}

pub(crate) struct Witnesses<'a> {
    notarize: Witness<'a>,
    finalize: Option<Witness<'a>>,
}

impl<'a> Witness<'a> {
    fn parse(input: &'a [u8]) -> Result<(Self, &'a [u8]), ProgramError> {
        // Full witnesses start with the two SSWU branch bits.
        match input.first().copied() {
            Some(0..=3) => {
                let (bytes, rest) = input.split_at_checked(FULL_WITNESS_BYTES).ok_or(INVALID)?;
                Ok((Self::Full(bytes), rest))
            }
            Some(COMPACT_WITNESS_TAG) => {
                let (bytes, rest) = input[1..]
                    .split_at_checked(COMPACT_WITNESS_BYTES)
                    .ok_or(INVALID)?;
                Ok((Self::Compact(bytes), rest))
            }
            _ => Err(INVALID),
        }
    }
}

impl<'a> Certificate<'a> {
    #[cfg(feature = "drand-settlement-devnet")]
    pub(crate) fn parse(input: &'a [u8]) -> Result<(Self, &'a [u8]), ProgramError> {
        let slot = Self::slot_from_header(input)?;
        let committee = DevnetVoters::for_slot(slot)?;
        Self::parse_votes(input, MIN_BITMAP_BYTES, committee.len())
    }

    pub(crate) fn slot_from_header(input: &[u8]) -> Result<u64, ProgramError> {
        Ok(u64::from_le_bytes(
            input.get(1..9).ok_or(INVALID)?.try_into().unwrap(),
        ))
    }

    #[cfg(feature = "drand-prepared")]
    pub(crate) fn parse_prepared(
        input: &'a [u8],
        ranked: &PreparedVoters<'_>,
    ) -> Result<(Self, &'a [u8]), ProgramError> {
        let width = ranked.len().div_ceil(8).max(MIN_BITMAP_BYTES);
        Self::parse_votes(input, width, ranked.len())
    }

    fn parse_votes(
        input: &'a [u8],
        bitmap_bytes: usize,
        voter_count: usize,
    ) -> Result<(Self, &'a [u8]), ProgramError> {
        let kind = *input.first().ok_or(INVALID)?;
        let aggregate_bytes = bitmap_bytes + SIGNATURE_BYTES;
        let size = match kind {
            0 => BLOCK_HEADER + aggregate_bytes,
            1 => BLOCK_HEADER + 2 * aggregate_bytes,
            _ => return Err(INVALID),
        };
        let (wire, rest) = input.split_at_checked(size).ok_or(INVALID)?;
        let slot = Self::slot_from_header(wire)?;
        let notarize_end = BLOCK_HEADER + aggregate_bytes;
        let notarize = Vote::parse(&wire[BLOCK_HEADER..notarize_end], bitmap_bytes, voter_count)?;
        let finalize = if kind == 1 {
            Some(Vote::parse(
                &wire[notarize_end..],
                bitmap_bytes,
                voter_count,
            )?)
        } else {
            None
        };
        Ok((
            Self {
                slot,
                block: &wire[9..41],
                notarize,
                finalize,
                wire,
            },
            rest,
        ))
    }

    pub(crate) fn digest(
        &self,
        program: &Pubkey,
        release: &crate::release::Release,
        ancestry: &[u8],
    ) -> [u8; 32] {
        hashv(&[
            DOMAIN,
            program.as_ref(),
            &release.poll,
            &release.closes_at.to_le_bytes(),
            &release.closed_slot.to_le_bytes(),
            &release.total.to_le_bytes(),
            &release.entry_count.to_le_bytes(),
            self.wire,
            ancestry,
        ])
        .to_bytes()
    }

    // A certified Alpenglow block finalizes each of its ancestors. Check the
    // signed block ID against every parent inclusion proof down to the lock.
    #[cfg(feature = "drand-settlement-devnet")]
    pub(crate) fn verify_close_ancestry<'b>(
        &self,
        args: &'b [u8],
        close_slot: u64,
    ) -> Result<(&'b [u8], &'b [u8]), ProgramError> {
        DevnetVoters::for_slot(close_slot)?;
        self.verify_ancestry(args, close_slot, MAX_INLINE_ANCESTRY_BYTES)
    }

    pub(crate) fn verify_ancestry<'b>(
        &self,
        args: &'b [u8],
        close_slot: u64,
        byte_limit: usize,
    ) -> Result<(&'b [u8], &'b [u8]), ProgramError> {
        let (&links, mut rest) = args.split_first().ok_or(INVALID)?;
        if !(1..=MAX_ANCESTOR_LINKS).contains(&links) || self.slot <= close_slot {
            return Err(INVALID);
        }
        let mut child_slot = self.slot;
        let mut child_id = self.block;
        for _ in 0..links {
            let (parent, next) = rest.split_at_checked(45).ok_or(INVALID)?;
            let parent_slot = u64::from_le_bytes(parent[..8].try_into().unwrap());
            let parent_id = &parent[8..40];
            let fec_count = u32::from_le_bytes(parent[40..44].try_into().unwrap());
            if parent_slot < close_slot
                || parent_slot >= child_slot
                || !(1..=1_024).contains(&fec_count)
            {
                return Err(INVALID);
            }
            // There are fec_count FEC leaves followed by the parent leaf.
            // ceil(log2(fec_count + 1)) equals the bit length of fec_count.
            let depth = (u32::BITS - fec_count.leading_zeros()) as usize;
            if usize::from(parent[44]) != depth {
                return Err(INVALID);
            }
            let (path, next) = next.split_at_checked(depth * 20).ok_or(INVALID)?;
            if args.len() - next.len() > byte_limit {
                return Err(INVALID);
            }

            let mut node = hashv(&[&parent[..44]]).to_bytes();
            let mut index = fec_count;
            for sibling in path.chunks_exact(20) {
                let (left, right) = if index & 1 == 0 {
                    (&node[..20], sibling)
                } else {
                    (sibling, &node[..20])
                };
                node = hashv(&[MERKLE_NODE, left, right]).to_bytes();
                index >>= 1;
            }
            if node != child_id {
                return Err(INVALID);
            }
            rest = next;
            child_slot = parent_slot;
            child_id = parent_id;
        }
        if child_slot != close_slot {
            return Err(INVALID);
        }
        Ok((&args[..args.len() - rest.len()], rest))
    }

    pub(crate) fn parse_witnesses<'b>(
        &self,
        input: &'b [u8],
    ) -> Result<(Witnesses<'b>, &'b [u8]), ProgramError> {
        let (notarize, rest) = Witness::parse(input)?;
        let (finalize, receipts) = if self.finalize.is_some() {
            let (witness, rest) = Witness::parse(rest)?;
            (Some(witness), rest)
        } else {
            (None, rest)
        };
        Ok((Witnesses { notarize, finalize }, receipts))
    }

    #[cfg(feature = "drand-settlement-devnet")]
    pub(crate) fn verify(&self, witnesses: Witnesses<'_>) -> ProgramResult {
        let committee = DevnetVoters::for_slot(self.slot)?;
        self.verify_votes(witnesses, committee.shred_version, &committee)
    }

    #[cfg(feature = "drand-prepared")]
    pub(crate) fn verify_prepared(
        &self,
        witnesses: Witnesses<'_>,
        ranked: &PreparedVoters<'_>,
    ) -> ProgramResult {
        self.verify_votes(witnesses, PREPARED_SHRED_VERSION, ranked)
    }

    fn verify_votes(
        &self,
        witnesses: Witnesses<'_>,
        shred_version: u16,
        committee: &impl VoterSet,
    ) -> ProgramResult {
        let mut notarize = [0u8; 43];
        notarize[0] = 1;
        notarize[1..9].copy_from_slice(&self.slot.to_le_bytes());
        notarize[9..41].copy_from_slice(self.block);
        notarize[41..].copy_from_slice(&shred_version.to_le_bytes());
        match &self.finalize {
            None => self
                .notarize
                .verify(80, &notarize, witnesses.notarize, committee),
            Some(finalize) => {
                let mut message = [0u8; 11];
                message[0] = 2;
                message[1..9].copy_from_slice(&self.slot.to_le_bytes());
                message[9..].copy_from_slice(&shred_version.to_le_bytes());
                self.notarize
                    .verify(60, &notarize, witnesses.notarize, committee)?;
                finalize.verify(60, &message, witnesses.finalize.ok_or(INVALID)?, committee)
            }
        }
    }
}

impl<'a> Vote<'a> {
    fn parse(
        bytes: &'a [u8],
        bitmap_bytes: usize,
        voter_count: usize,
    ) -> Result<Self, ProgramError> {
        let (ranks, signature) = bytes.split_at_checked(bitmap_bytes).ok_or(INVALID)?;
        let signature: &[u8; SIGNATURE_BYTES] = signature.try_into().map_err(|_| INVALID)?;
        let (tail, remaining) = (voter_count / 8, voter_count % 8);
        let out_of_range = if remaining == 0 {
            tail
        } else {
            if ranks.get(tail).copied().ok_or(INVALID)? >> remaining != 0 {
                return Err(INVALID);
            }
            tail + 1
        };
        if ranks
            .get(out_of_range..)
            .ok_or(INVALID)?
            .iter()
            .any(|byte| *byte != 0)
            || !ranks.iter().any(|byte| *byte != 0)
            || signature[0] & 0x40 != 0
        {
            return Err(INVALID);
        }
        Ok(Self { ranks, signature })
    }

    fn signed(&self, rank: usize) -> bool {
        self.ranks[rank / 8] & (1 << (rank % 8)) != 0
    }

    fn verify(
        &self,
        threshold: u128,
        message: &[u8],
        witness: Witness<'_>,
        committee: &impl VoterSet,
    ) -> ProgramResult {
        let stake: u128 = (0..committee.len())
            .filter(|rank| self.signed(*rank))
            .map(|rank| u128::from(committee.voter(rank).0))
            .sum();
        if stake * 100 < u128::from(committee.total_stake()) * threshold {
            return Err(INVALID);
        }
        verify_bls(self, message, witness, committee)
    }
}

#[cfg(all(test, feature = "drand-settlement-devnet"))]
#[test]
fn a_certificate_after_rollover_uses_the_new_committee_and_proves_the_previous_close() {
    const AGGREGATE: usize = MIN_BITMAP_BYTES + SIGNATURE_BYTES;
    let boundary = next_voters::EPOCH * voters::SLOTS_PER_EPOCH;
    let close_slot = boundary - 1;
    let old = DevnetVoters::for_slot(close_slot).unwrap();
    let new = DevnetVoters::for_slot(boundary).unwrap();
    assert_eq!(old.total_stake(), voters::TOTAL_STAKE);
    assert_eq!(new.total_stake(), next_voters::TOTAL_STAKE);
    assert_ne!(old.voter(0).0, new.voter(0).0);
    assert!(DevnetVoters::for_slot(boundary + voters::SLOTS_PER_EPOCH).is_err());

    let mut ancestry = [0u8; 1 + 45 + 20];
    ancestry[0] = 1;
    ancestry[1..9].copy_from_slice(&close_slot.to_le_bytes());
    ancestry[41..45].copy_from_slice(&1u32.to_le_bytes());
    ancestry[45] = 1;
    let parent_leaf = hashv(&[&ancestry[1..45]]).to_bytes();
    let root = hashv(&[MERKLE_NODE, &ancestry[46..], &parent_leaf[..20]]).to_bytes();

    let mut wire = [0u8; BLOCK_HEADER + AGGREGATE];
    wire[1..9].copy_from_slice(&boundary.to_le_bytes());
    wire[9..41].copy_from_slice(&root);
    wire[BLOCK_HEADER] = 1;
    let (certificate, rest) = Certificate::parse(&wire).unwrap();
    assert!(rest.is_empty());
    assert_eq!(
        certificate
            .verify_close_ancestry(&ancestry, close_slot)
            .unwrap()
            .0,
        &ancestry[..]
    );
    assert!(certificate
        .verify_close_ancestry(&ancestry, boundary)
        .is_err());
    ancestry[46] = 1;
    assert!(certificate
        .verify_close_ancestry(&ancestry, close_slot)
        .is_err());
}

#[cfg(all(test, feature = "drand-settlement-devnet"))]
#[test]
fn slow_certificate_keeps_each_witness_separate_from_the_receipts() {
    const AGGREGATE: usize = MIN_BITMAP_BYTES + SIGNATURE_BYTES;
    let mut wire = [0u8; BLOCK_HEADER + 2 * AGGREGATE];
    wire[0] = 1;
    wire[1..9].copy_from_slice(&(voters::EPOCH * voters::SLOTS_PER_EPOCH).to_le_bytes());
    wire[BLOCK_HEADER] = 1;
    wire[BLOCK_HEADER + AGGREGATE] = 1;
    let (certificate, _) = Certificate::parse(&wire).unwrap();
    let mut input = vec![0; FULL_WITNESS_BYTES];
    input.push(COMPACT_WITNESS_TAG);
    input.extend([0x42; COMPACT_WITNESS_BYTES]);
    input.extend(b"receipts");
    let (witnesses, receipts) = certificate.parse_witnesses(&input).unwrap();
    assert!(
        matches!(witnesses.notarize, Witness::Full(bytes) if bytes.len() == FULL_WITNESS_BYTES)
    );
    assert!(
        matches!(witnesses.finalize, Some(Witness::Compact(bytes)) if bytes == [0x42; COMPACT_WITNESS_BYTES])
    );
    assert_eq!(receipts, b"receipts");
    assert!(certificate
        .parse_witnesses(&input[..FULL_WITNESS_BYTES + COMPACT_WITNESS_BYTES])
        .is_err());
}

#[cfg(all(test, feature = "drand-settlement-devnet"))]
#[test]
fn drand_certified_descendant_proves_the_exact_live_devnet_lock_block() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../tests/fixtures/drand-close-ancestry.json")).unwrap();
    fn hex(value: &serde_json::Value) -> Vec<u8> {
        let value = value.as_str().unwrap();
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
            .collect()
    }
    let wire = hex(&fixture["certificate"]);
    let mut ancestry = hex(&fixture["ancestry"]);
    let close_slot = fixture["closeSlot"].as_u64().unwrap();
    let (certificate, _) = Certificate::parse(&wire).unwrap();
    assert_eq!(certificate.slot, fixture["certifiedSlot"].as_u64().unwrap());
    let ancestry_len = ancestry.len();
    ancestry.extend_from_slice(b"witness");
    let (path, rest) = certificate
        .verify_close_ancestry(&ancestry, close_slot)
        .unwrap();
    assert_eq!(path.len(), ancestry_len);
    assert_eq!(rest, b"witness");
    for wrong_slot in [close_slot - 1, close_slot + 1] {
        assert!(certificate
            .verify_close_ancestry(&ancestry, wrong_slot)
            .is_err());
    }
    assert!(certificate
        .verify_close_ancestry(&ancestry[..ancestry_len - 1], close_slot)
        .is_err());
    for byte in [0, 9, 41, 45, ancestry_len - 1] {
        let mut changed = ancestry.clone();
        changed[byte] ^= 1;
        assert!(certificate
            .verify_close_ancestry(&changed, close_slot)
            .is_err());
    }
}

#[cfg(not(target_os = "solana"))]
fn verify_bls(_: &Vote<'_>, _: &[u8], _: Witness<'_>, _: &impl VoterSet) -> ProgramResult {
    Err(INVALID)
}

#[cfg(target_os = "solana")]
#[inline(never)]
fn verify_bls(
    vote: &Vote<'_>,
    message: &[u8],
    witness: Witness<'_>,
    committee: &impl VoterSet,
) -> ProgramResult {
    use solana_define_syscall::define_syscall;
    define_syscall!(fn sol_curve_decompress(curve_id: u64, point: *const u8, result: *mut u8) -> u64);
    define_syscall!(fn sol_curve_group_op(curve_id: u64, op: u64, left: *const u8, right: *const u8, out: *mut u8) -> u64);
    define_syscall!(fn sol_curve_pairing_map(curve_id: u64, count: u64, g1: *const u8, g2: *const u8, out: *mut u8) -> u64);
    const G1_BE: u64 = 0x85;
    const G2_BE: u64 = 0x86;
    const PAIRING_BE: u64 = 0x84;
    const ADD: u64 = 0;
    const SUBTRACT: u64 = 1;
    const NEGATIVE_GENERATOR: [u8; 96] = [
        0x17, 0xf1, 0xd3, 0xa7, 0x31, 0x97, 0xd7, 0x94, 0x26, 0x95, 0x63, 0x8c, 0x4f, 0xa9, 0xac,
        0x0f, 0xc3, 0x68, 0x8c, 0x4f, 0x97, 0x74, 0xb9, 0x05, 0xa1, 0x4e, 0x3a, 0x3f, 0x17, 0x1b,
        0xac, 0x58, 0x6c, 0x55, 0xe8, 0x3f, 0xf9, 0x7a, 0x1a, 0xef, 0xfb, 0x3a, 0xf0, 0x0a, 0xdb,
        0x22, 0xc6, 0xbb, 0x11, 0x4d, 0x1d, 0x68, 0x55, 0xd5, 0x45, 0xa8, 0xaa, 0x7d, 0x76, 0xc8,
        0xcf, 0x2e, 0x21, 0xf2, 0x67, 0x81, 0x6a, 0xef, 0x1d, 0xb5, 0x07, 0xc9, 0x66, 0x55, 0xb9,
        0xd5, 0xca, 0xac, 0x42, 0x36, 0x4e, 0x6f, 0x38, 0xba, 0x0e, 0xcb, 0x75, 0x1b, 0xad, 0x54,
        0xdc, 0xd6, 0xb9, 0x39, 0xc2, 0xca,
    ];
    // For a dense signer bitmap, subtract the non-signers from the pinned
    // aggregate. The stake threshold above still counts the actual signers.
    let signer_count: usize = vote
        .ranks
        .iter()
        .map(|byte| byte.count_ones() as usize)
        .sum();
    let use_complement = signer_count > committee.len() / 2;
    let mut keys = (0..committee.len())
        .filter(|rank| vote.signed(*rank) != use_complement)
        .map(|rank| committee.voter(rank).1);
    let (mut combined, operation) = if use_complement {
        (*committee.aggregate_key(), SUBTRACT)
    } else {
        (*keys.next().ok_or(INVALID)?, ADD)
    };
    let mut scratch = [0u8; 96];
    let (mut input, mut output) = (&mut combined, &mut scratch);
    for key in keys {
        if unsafe {
            sol_curve_group_op(
                G1_BE,
                operation,
                input.as_ptr(),
                key.as_ptr(),
                output.as_mut_ptr(),
            )
        } != 0
        {
            return Err(INVALID);
        }
        core::mem::swap(&mut input, &mut output);
    }
    if input[0] & 0x40 != 0 {
        return Err(INVALID);
    }
    let bytes = match witness {
        Witness::Full(bytes) | Witness::Compact(bytes) => bytes,
    };
    let mut payload = Vec::with_capacity(bytes.len() + message.len());
    payload.extend_from_slice(bytes);
    payload.extend_from_slice(message);
    let point = match witness {
        Witness::Full(_) => {
            bls381_hash::hash_to_g2_fat_for_pairing(bls381_hash::dst::G2_RO, &payload)
        }
        Witness::Compact(_) => bls381_hash::hash_to_g2(bls381_hash::dst::G2_RO, &payload),
    }
    .map_err(|_| INVALID)?;
    let mut g1 = [0u8; 192];
    g1[..96].copy_from_slice(input);
    g1[96..].copy_from_slice(&NEGATIVE_GENERATOR);
    let mut g2 = [0u8; 384];
    g2[..192].copy_from_slice(&point);
    if unsafe { sol_curve_decompress(G2_BE, vote.signature.as_ptr(), g2[192..].as_mut_ptr()) } != 0
    {
        return Err(INVALID);
    }
    let mut gt = [0u8; 576];
    if unsafe { sol_curve_pairing_map(PAIRING_BE, 2, g1.as_ptr(), g2.as_ptr(), gt.as_mut_ptr()) }
        != 0
        || gt[575] != 1
        || gt[..575].iter().any(|byte| *byte != 0)
    {
        return Err(INVALID);
    }
    Ok(())
}
