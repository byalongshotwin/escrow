use sha2::{Digest, Sha512};
use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_program::{
    account_info::AccountInfo,
    entrypoint::ProgramResult,
    instruction::{get_stack_height, TRANSACTION_LEVEL_STACK_HEIGHT},
    program_error::ProgramError,
    pubkey::Pubkey,
};

// This instruction verifies the signed upper time bound of a digest. The digest
// still needs to be recomputed from a verified Solana finality certificate by
// any future settlement instruction using this verifier.
const INVALID: ProgramError = ProgramError::InvalidInstructionData;
const CLOCK_KEYS: [[u8; 32]; 2] = [
    [
        191, 96, 162, 122, 248, 96, 42, 204, 115, 149, 99, 240, 34, 70, 5, 81, 119, 128, 231, 80,
        36, 134, 75, 249, 186, 18, 66, 143, 95, 228, 110, 38,
    ], // TimeNL
    [
        136, 21, 99, 198, 15, 245, 143, 188, 181, 250, 68, 20, 76, 22, 29, 77, 166, 241, 10, 154,
        94, 177, 79, 244, 236, 62, 15, 48, 50, 100, 217, 96,
    ], // time.txryan.com
];
const SHARD: usize = 32;
const DIGEST_AND_DEADLINE: usize = 40;
const BRANCH_HEADER: usize = 5;
const DELEGATION_CONTEXT: &[u8] = b"Roughtime v1 delegation signature\0";
const RESPONSE_CONTEXT: &[u8] = b"Roughtime v1 response signature\0";
const ED25519: Pubkey = solana_program::pubkey!("Ed25519SigVerify111111111111111111111111111");
const SIGNATURE_COUNT: usize = 2 * CLOCK_KEYS.len();
const OFFSETS_LEN: usize = 14;
const PRECOMPILE_HEADER_LEN: usize = 2 + SIGNATURE_COUNT * OFFSETS_LEN;

fn hash(parts: &[&[u8]]) -> [u8; SHARD] {
    let mut sha = Sha512::new();
    for part in parts {
        sha.update(part);
    }
    sha.finalize()[..SHARD].try_into().unwrap()
}

fn request_leaf(key: &[u8; SHARD], digest: &[u8]) -> [u8; SHARD] {
    // Canonical RFC 10049 UDP request, with 1024 bytes of message including padding.
    let server = hash(&[&[255], key]);
    let mut request = [0; 1036];
    request[..8].copy_from_slice(b"ROUGHTIM");
    let mut offset = 8;
    for value in [1024u32, 5, 4, 36, 68, 72] {
        request[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        offset += 4;
    }
    request[32..52].copy_from_slice(b"VER\0SRV\0NONCTYPEZZZZ");
    request[52..56].copy_from_slice(&1u32.to_le_bytes());
    request[56..88].copy_from_slice(&server);
    request[88..120].copy_from_slice(digest);
    hash(&[&[0], &request])
}

fn number(bytes: &[u8]) -> Result<u64, ProgramError> {
    Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| INVALID)?))
}

fn word(bytes: &[u8]) -> Result<u32, ProgramError> {
    Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| INVALID)?))
}

fn verified_messages(data: &[u8]) -> Result<[([u8; SHARD], &[u8]); SIGNATURE_COUNT], ProgramError> {
    if data.len() < PRECOMPILE_HEADER_LEN || data[..2] != [SIGNATURE_COUNT as u8, 0] {
        return Err(INVALID);
    }
    let mut cursor = PRECOMPILE_HEADER_LEN;
    let mut messages = [([0; SHARD], &data[..0]); SIGNATURE_COUNT];
    for (offsets, output) in data[2..PRECOMPILE_HEADER_LEN]
        .chunks_exact(OFFSETS_LEN)
        .zip(&mut messages)
    {
        let field = |i: usize| u16::from_le_bytes([offsets[i], offsets[i + 1]]);
        let key_start = usize::from(field(4));
        let signature_start = usize::from(field(0));
        let message_start = usize::from(field(8));
        let end = message_start + usize::from(field(10));
        if key_start != cursor
            || signature_start != key_start + SHARD
            || message_start != signature_start + 64
            || [field(2), field(6), field(12)] != [u16::MAX; 3]
            || end > data.len()
        {
            return Err(INVALID);
        }
        *output = (
            data[key_start..signature_start].try_into().unwrap(),
            &data[message_start..end],
        );
        cursor = end;
    }
    if cursor != data.len() {
        return Err(INVALID);
    }
    Ok(messages)
}

fn fields<'a, const N: usize>(
    bytes: &'a [u8],
    names: &[[u8; 4]; N],
) -> Result<[&'a [u8]; N], ProgramError> {
    let header_len = N * 8;
    let values = bytes.get(header_len..).ok_or(INVALID)?;
    if word(&bytes[..4])? as usize != N {
        return Err(INVALID);
    }

    let mut start = 0;
    let mut result = [&bytes[..0]; N];
    for (index, name) in names.iter().enumerate() {
        let tag_offset = (N + index) * 4;
        if &bytes[tag_offset..tag_offset + 4] != name {
            return Err(INVALID);
        }
        let end = if index + 1 == N {
            values.len()
        } else {
            word(&bytes[(index + 1) * 4..(index + 2) * 4])? as usize
        };
        if end % 4 != 0 {
            return Err(INVALID);
        }
        result[index] = values.get(start..end).ok_or(INVALID)?;
        start = end;
    }
    Ok(result)
}

fn require_timestamp(
    digest: &[u8],
    deadline: u64,
    key: &[u8; SHARD],
    mut leaf_index: u32,
    siblings: &[u8],
    delegated_key: [u8; SHARD],
    delegation: &[u8],
    signed_response: &[u8],
) -> ProgramResult {
    let [public_key, min, max] = fields(
        delegation.strip_prefix(DELEGATION_CONTEXT).ok_or(INVALID)?,
        &[*b"PUBK", *b"MINT", *b"MAXT"],
    )?;
    let [version, radius, midpoint, versions, root] = fields(
        signed_response
            .strip_prefix(RESPONSE_CONTEXT)
            .ok_or(INVALID)?,
        &[*b"VER\0", *b"RADI", *b"MIDP", *b"VERS", *b"ROOT"],
    )?;
    let midpoint = number(midpoint)?;
    let radius = u64::from(word(radius)?);
    if public_key != delegated_key
        || word(version)? != 1
        || versions.len() > 128
        || !versions
            .chunks_exact(4)
            .any(|value| value == 1u32.to_le_bytes())
        || radius == 0
        || midpoint < number(min)?
        || midpoint > number(max)?
        || midpoint.checked_add(radius).ok_or(INVALID)? >= deadline
    {
        return Err(INVALID);
    }

    let mut node = request_leaf(key, digest);
    for sibling in siblings.chunks_exact(SHARD) {
        node = if leaf_index & 1 == 0 {
            hash(&[&[1], &node, sibling])
        } else {
            hash(&[&[1], sibling, &node])
        };
        leaf_index >>= 1;
    }
    if leaf_index != 0 || root != node {
        return Err(INVALID);
    }
    Ok(())
}

pub(crate) fn check(program: &Pubkey, accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    check_receipts(program, instructions, args)
}

#[cfg(feature = "drand-verifier")]
pub(crate) fn check_bound_receipts(
    program: &Pubkey,
    instructions: &AccountInfo<'_>,
    args: &[u8],
    digest: [u8; 32],
    before: u64,
) -> ProgramResult {
    let (claimed, rest) = args.split_at_checked(SHARD).ok_or(INVALID)?;
    let cutoff = rest.get(..8).ok_or(INVALID)?;
    if claimed != digest || number(cutoff)? != before {
        return Err(INVALID);
    }
    check_receipts(program, instructions, args)
}

fn check_receipts(program: &Pubkey, instructions: &AccountInfo<'_>, args: &[u8]) -> ProgramResult {
    let current = usize::from(load_current_index_checked(instructions)?);
    if get_stack_height() > TRANSACTION_LEVEL_STACK_HEIGHT
        || load_instruction_at_checked(current, instructions)?.program_id != *program
    {
        return Err(INVALID);
    }
    let previous = current.checked_sub(1).ok_or(INVALID)?;
    let precompile = load_instruction_at_checked(previous, instructions)?;
    if precompile.program_id != ED25519 || !precompile.accounts.is_empty() {
        return Err(INVALID);
    }
    let messages = verified_messages(&precompile.data)?;
    let (header, mut branches) = args.split_at_checked(DIGEST_AND_DEADLINE).ok_or(INVALID)?;
    let deadline = number(&header[SHARD..])?;
    for (index, key) in CLOCK_KEYS.iter().enumerate() {
        let (branch, rest) = branches.split_at_checked(BRANCH_HEADER).ok_or(INVALID)?;
        let sibling_count = usize::from(branch[4]);
        if sibling_count > 32 {
            return Err(INVALID);
        }
        let (siblings, rest) = rest
            .split_at_checked(sibling_count * SHARD)
            .ok_or(INVALID)?;
        branches = rest;
        let [(authority, delegation), (delegated_key, response)] =
            [messages[index * 2], messages[index * 2 + 1]];
        if &authority != key {
            return Err(INVALID);
        }
        require_timestamp(
            &header[..SHARD],
            deadline,
            key,
            word(&branch[..4])?,
            siblings,
            delegated_key,
            delegation,
            response,
        )?;
    }
    if !branches.is_empty() {
        return Err(INVALID);
    }
    Ok(())
}
