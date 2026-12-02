use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint::ProgramResult,
    program_error::ProgramError, pubkey::Pubkey, rent::Rent, sysvar::Sysvar,
};

use crate::{
    epoch_stakes::{self, EpochStakes},
    vault_close::{close_program_account, require_rent_sponsor},
    REVEAL_SECONDS,
};

const CACHE_TAG: &[u8; 8] = b"LSVOTR03";
const HEADER: usize = 160;
const ROW: usize = 104;
const MAX_BATCH: usize = 64;
const INVALID: ProgramError = ProgramError::InvalidAccountData;

struct CacheHeader {
    epoch: u64,
    count: usize,
    prepared: usize,
    stake: u64,
    sponsor: Pubkey,
}

impl CacheHeader {
    fn read(data: &[u8]) -> Result<Self, ProgramError> {
        let prefix = data.get(..HEADER).ok_or(INVALID)?;
        if &prefix[..8] != CACHE_TAG {
            return Err(INVALID);
        }
        let header = Self {
            epoch: u64::from_le_bytes(prefix[8..16].try_into().unwrap()),
            count: usize::from(u16::from_le_bytes(prefix[16..18].try_into().unwrap())),
            prepared: usize::from(u16::from_le_bytes(prefix[18..20].try_into().unwrap())),
            stake: u64::from_le_bytes(prefix[20..28].try_into().unwrap()),
            sponsor: Pubkey::new_from_array(prefix[124..156].try_into().unwrap()),
        };
        if !(1..=epoch_stakes::MAX_ROWS).contains(&header.count)
            || header.prepared > header.count
            || header.stake == 0
            || data.len() != HEADER + header.count * ROW
        {
            return Err(INVALID);
        }
        Ok(header)
    }
}

pub(crate) struct PreparedVoters<'a> {
    pub(crate) total: u64,
    pub(crate) aggregate: &'a [u8; 96],
    pub(crate) ranked: &'a [[u8; ROW]],
}

fn check_cache(program: &Pubkey, cache: &AccountInfo<'_>) -> ProgramResult {
    if cache.owner != program || cache.executable {
        return Err(INVALID);
    }
    Ok(())
}

pub(crate) fn prepared<'a>(
    program: &Pubkey,
    cache: &AccountInfo<'_>,
    data: &'a [u8],
    certificate_slot: u64,
) -> Result<PreparedVoters<'a>, ProgramError> {
    check_cache(program, cache)?;
    let header = CacheHeader::read(data)?;
    if header.prepared != header.count
        || header.epoch != epoch_stakes::snapshot_epoch(certificate_slot)?
    {
        return Err(INVALID);
    }
    Ok(PreparedVoters {
        total: header.stake,
        aggregate: data[28..124].try_into().unwrap(),
        ranked: data[HEADER..].as_chunks::<ROW>().0,
    })
}

// The sponsor allocates this epoch's seeded account in the same transaction.
// Its first write authenticates the runtime snapshot and fixes the rank order.
pub(crate) fn initialize(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [source, cache, sponsor] = accounts else {
        return Err(INVALID);
    };
    let slot = u64::from_le_bytes(args.try_into().map_err(|_| INVALID)?);
    check_cache(program, cache)?;
    require_rent_sponsor(sponsor)?;
    let epoch = epoch_stakes::snapshot_epoch(slot)?;
    let seed = format!("voters:{epoch}");
    let expected = Pubkey::create_with_seed(sponsor.key, &seed, program).map_err(|_| INVALID)?;
    if cache.key != &expected
        || !cache.is_writable
        || !Rent::get()?.is_exempt(cache.lamports(), cache.data_len())
    {
        return Err(INVALID);
    }
    epoch_stakes::authenticate(source, epoch)?;
    let source_data = source.try_borrow_data()?;
    let stakes = EpochStakes::parse(&source_data, epoch)?;
    let count = stakes.rank_index.len();
    let mut data = cache.try_borrow_mut_data()?;
    if data.len() != HEADER + count * ROW || data[..HEADER].iter().any(|&byte| byte != 0) {
        return Err(INVALID);
    }
    let (header, cache_rows) = data.split_at_mut(HEADER);
    header[..8].copy_from_slice(CACHE_TAG);
    header[8..16].copy_from_slice(&epoch.to_le_bytes());
    header[16..18].copy_from_slice(&(count as u16).to_le_bytes());
    header[20..28].copy_from_slice(&stakes.eligible_stake.to_le_bytes());
    header[124..156].copy_from_slice(sponsor.key.as_ref());
    for (cache_row, index) in cache_rows
        .as_chunks_mut::<ROW>()
        .0
        .iter_mut()
        .zip(stakes.rank_index)
    {
        let row = &stakes.rows[usize::from(index)];
        cache_row[..8].copy_from_slice(&EpochStakes::stake(row).to_le_bytes());
        cache_row[8..10].copy_from_slice(&index.to_le_bytes());
    }
    Ok(())
}

pub(crate) fn reclaim(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [cache, recipient] = accounts else {
        return Err(INVALID);
    };
    check_cache(program, cache)?;
    let header = CacheHeader::read(&cache.try_borrow_data()?)?;
    if !args.is_empty() || recipient.key != &header.sponsor {
        return Err(INVALID);
    }
    if header.prepared == header.count || !recipient.is_signer {
        let clock = Clock::get()?;
        // The snapshot for epoch E authenticates certificates in E + 1.
        // In the next epoch the chain's monotonic clock begins at or after
        // any close that certificate could prove. Keep its full reveal window.
        let certificate_epoch = header.epoch.checked_add(1).ok_or(INVALID)?;
        let expired_at = clock
            .epoch_start_timestamp
            .checked_add(REVEAL_SECONDS)
            .ok_or(INVALID)?;
        if clock.epoch <= certificate_epoch || clock.unix_timestamp < expired_at {
            return Err(crate::LongshotError::TooEarly.into());
        }
    }
    close_program_account(cache, recipient)
}

pub(crate) fn append(program: &Pubkey, accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [source, cache] = accounts else {
        return Err(INVALID);
    };
    let args: &[u8; 3] = args.try_into().map_err(|_| INVALID)?;
    let start = usize::from(u16::from_le_bytes(args[..2].try_into().unwrap()));
    let length = usize::from(args[2]);
    check_cache(program, cache)?;
    if !cache.is_writable || !(1..=MAX_BATCH).contains(&length) {
        return Err(INVALID);
    }
    let mut data = cache.try_borrow_mut_data()?;
    let header = CacheHeader::read(&data)?;
    epoch_stakes::authenticate(source, header.epoch)?;
    let end = start + length;
    if end > header.count {
        return Err(INVALID);
    }
    if end <= header.prepared {
        return Ok(());
    }
    if start != header.prepared {
        return Err(INVALID);
    }
    // The runtime snapshot is immutable at this epoch's address. We only
    // decode rows selected by the index committed during initialization.
    let source_data = source.try_borrow_data()?;
    let (rows, _) = epoch_stakes::read_snapshot(&source_data, header.epoch)?;
    let mut aggregate: [u8; 96] = data[28..124].try_into().unwrap();
    for (rank, cache_row) in data[HEADER..].as_chunks_mut::<ROW>().0[start..end]
        .iter_mut()
        .enumerate()
    {
        let index = usize::from(u16::from_le_bytes(cache_row[8..10].try_into().unwrap()));
        let row = rows.get(index).ok_or(INVALID)?;
        let rank = start + rank;
        if usize::from(EpochStakes::rank(row)) != rank || cache_row[..8] != row[64..72] {
            return Err(INVALID);
        }
        let key = epoch_stakes::decode_key(EpochStakes::compressed_key(row))?;
        epoch_stakes::add_key(&mut aggregate, &key, rank == 0)?;
        cache_row[8..].copy_from_slice(&key);
    }
    data[28..124].copy_from_slice(&aggregate);
    data[18..20].copy_from_slice(&(end as u16).to_le_bytes());
    Ok(())
}
