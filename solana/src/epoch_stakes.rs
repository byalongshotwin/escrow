use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, epoch_schedule::EpochSchedule,
    program_error::ProgramError, pubkey::Pubkey, sysvar::Sysvar,
};

const OWNER: Pubkey = solana_program::pubkey!("EpochStakes11111111111111111111111111111111");
const HEADER_BYTES: usize = 32;
const ROW_BYTES: usize = 264;
pub(crate) const MAX_ROWS: usize = 2_000;
const UNRANKED: u16 = u16::MAX;
const INVALID: ProgramError = ProgramError::InvalidAccountData;

// Draft SIMD-0676 v1. The vote-key order in the account differs from the
// signer order in a certificate. The rank index borrows all key bytes.
pub(crate) struct EpochStakes<'a> {
    pub(crate) rows: &'a [[u8; ROW_BYTES]],
    pub(crate) rank_index: Vec<u16>,
    pub(crate) eligible_stake: u64,
}

impl<'a> EpochStakes<'a> {
    pub(crate) fn parse(data: &'a [u8], epoch: u64) -> Result<Self, ProgramError> {
        let (rows, stated_total) = read_snapshot(data, epoch)?;
        let mut rank_index = vec![UNRANKED; rows.len()];
        let mut previous_key: Option<&[u8]> = None;
        let mut total = 0u64;
        let mut eligible_stake = 0u64;
        let mut ranked = 0;
        for (index, row) in rows.iter().enumerate() {
            let vote_key = &row[..32];
            if previous_key.is_some_and(|previous| previous >= vote_key)
                || row[86..96].iter().chain(&row[260..]).any(|&byte| byte != 0)
            {
                return Err(INVALID);
            }
            previous_key = Some(vote_key);
            let stake = Self::stake(row);
            total = total.checked_add(stake).ok_or(INVALID)?;
            let rank = Self::rank(row);
            if rank == UNRANKED {
                continue;
            }
            let target = rank_index.get_mut(usize::from(rank)).ok_or(INVALID)?;
            if *target != UNRANKED || stake == 0 || row[96] & 0xc0 != 0x80 {
                return Err(INVALID);
            }
            *target = index as u16;
            eligible_stake = eligible_stake.checked_add(stake).ok_or(INVALID)?;
            ranked += 1;
        }
        if ranked == 0 || total != stated_total {
            return Err(INVALID);
        }
        rank_index.truncate(ranked);
        let mut previous_stake = total;
        for &index in &rank_index {
            let stake = Self::stake(rows.get(usize::from(index)).ok_or(INVALID)?);
            if stake > previous_stake {
                return Err(INVALID);
            }
            previous_stake = stake;
        }
        Ok(Self {
            rows,
            rank_index,
            eligible_stake,
        })
    }

    pub(crate) fn stake(row: &[u8; ROW_BYTES]) -> u64 {
        u64::from_le_bytes(row[64..72].try_into().unwrap())
    }

    pub(crate) fn rank(row: &[u8; ROW_BYTES]) -> u16 {
        u16::from_le_bytes(row[84..86].try_into().unwrap())
    }

    pub(crate) fn compressed_key(row: &[u8; ROW_BYTES]) -> &[u8; 48] {
        row[96..144].try_into().unwrap()
    }
}

pub(crate) fn snapshot_epoch(certificate_slot: u64) -> Result<u64, ProgramError> {
    EpochSchedule::get()?
        .get_epoch(certificate_slot)
        .checked_sub(1)
        .ok_or(INVALID)
}

pub(crate) fn authenticate(account: &AccountInfo<'_>, epoch: u64) -> ProgramResult {
    let (expected, _) =
        Pubkey::find_program_address(&[b"epoch_stakes", &epoch.to_le_bytes()], &OWNER);
    if account.owner != &OWNER || account.key != &expected || account.executable {
        return Err(INVALID);
    }
    Ok(())
}

#[cfg(feature = "drand-settlement-mainnet")]
pub(crate) fn require_current_snapshot(account: &AccountInfo<'_>) -> ProgramResult {
    use solana_program::clock::Clock;
    let epoch = Clock::get()?.epoch.checked_sub(1).ok_or(INVALID)?;
    authenticate(account, epoch)?;
    read_snapshot(&account.try_borrow_data()?, epoch)?;
    Ok(())
}

pub(crate) fn read_snapshot(
    data: &[u8],
    epoch: u64,
) -> Result<(&[[u8; ROW_BYTES]], u64), ProgramError> {
    let (header, bytes) = data.split_at_checked(HEADER_BYTES).ok_or(INVALID)?;
    let (rows, trailing) = bytes.as_chunks::<ROW_BYTES>();
    let count = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if u32::from_le_bytes(header[..4].try_into().unwrap()) != 1
        || u64::from_le_bytes(header[8..16].try_into().unwrap()) != epoch
        || header[24..].iter().any(|&byte| byte != 0)
        || !(1..=MAX_ROWS).contains(&count)
        || rows.len() != count
        || !trailing.is_empty()
    {
        return Err(INVALID);
    }
    Ok((rows, u64::from_le_bytes(header[16..24].try_into().unwrap())))
}

// This instruction is compiled only into the scale fixture. It measures the
// cost of deriving a range aggregate directly from the authenticated account.
#[cfg(feature = "drand-scale-fixture")]
pub(crate) fn scale_fixture(accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [account] = accounts else {
        return Err(INVALID);
    };
    let args: &[u8; 115] = args.try_into().map_err(|_| INVALID)?;
    let slot = u64::from_le_bytes(args[..8].try_into().unwrap());
    let start = usize::from(u16::from_le_bytes(args[8..10].try_into().unwrap()));
    let length = usize::from(args[10]);
    let expected_total = u64::from_le_bytes(args[11..19].try_into().unwrap());
    let expected_key = &args[19..];
    let epoch = snapshot_epoch(slot)?;
    authenticate(account, epoch)?;
    let bytes = account.try_borrow_data()?;
    let stakes = EpochStakes::parse(&bytes, epoch)?;
    if !(1..=64).contains(&length)
        || start + length > stakes.rank_index.len()
        || expected_total != stakes.eligible_stake
    {
        return Err(INVALID);
    }
    let mut aggregate = [0; 96];
    for rank in start..start + length {
        let row = &stakes.rows[usize::from(stakes.rank_index[rank])];
        let key = decode_key(EpochStakes::compressed_key(row))?;
        add_key(&mut aggregate, &key, rank == start)?;
    }
    if aggregate.as_slice() != expected_key {
        return Err(INVALID);
    }
    Ok(())
}

#[cfg(not(target_os = "solana"))]
pub(crate) fn decode_key(_: &[u8; 48]) -> Result<[u8; 96], ProgramError> {
    Err(INVALID)
}

#[cfg(target_os = "solana")]
pub(crate) fn decode_key(compressed: &[u8; 48]) -> Result<[u8; 96], ProgramError> {
    use solana_define_syscall::define_syscall;
    define_syscall!(fn sol_curve_decompress(curve_id: u64, point: *const u8, result: *mut u8) -> u64);
    const G1_BE: u64 = 0x85;
    let mut decoded = [0; 96];
    if unsafe { sol_curve_decompress(G1_BE, compressed.as_ptr(), decoded.as_mut_ptr()) } != 0 {
        return Err(INVALID);
    }
    Ok(decoded)
}

pub(crate) fn add_key(aggregate: &mut [u8; 96], key: &[u8; 96], first: bool) -> ProgramResult {
    if first {
        *aggregate = *key;
        return Ok(());
    }
    add_points(aggregate, key)
}

#[cfg(not(target_os = "solana"))]
fn add_points(_: &mut [u8; 96], _: &[u8; 96]) -> ProgramResult {
    Err(INVALID)
}

#[cfg(target_os = "solana")]
fn add_points(aggregate: &mut [u8; 96], key: &[u8; 96]) -> ProgramResult {
    use solana_define_syscall::define_syscall;
    define_syscall!(fn sol_curve_group_op(curve_id: u64, op: u64, left: *const u8, right: *const u8, out: *mut u8) -> u64);
    const G1_BE: u64 = 0x85;
    const ADD: u64 = 0;
    let mut sum = [0; 96];
    if unsafe {
        sol_curve_group_op(
            G1_BE,
            ADD,
            aggregate.as_ptr(),
            key.as_ptr(),
            sum.as_mut_ptr(),
        )
    } != 0
    {
        return Err(INVALID);
    }
    *aggregate = sum;
    Ok(())
}
