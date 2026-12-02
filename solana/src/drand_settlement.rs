use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint::ProgramResult,
    program_error::ProgramError, pubkey::Pubkey, sysvar::Sysvar,
};

use crate::{
    drand_finality::{Certificate, Witnesses},
    drand_timestamp, read_entry, read_poll, release, save, save_poll,
    vault_round::MODE,
    LongshotError,
};

pub(crate) use crate::LOCKED;
pub(crate) const AUTHORIZED: u8 = 4;
const QUICKNET_GENESIS: i64 = 1_692_803_367;
const QUICKNET_PERIOD: i64 = 3;
const CLOSE_BUFFER: i64 = 45;

enum Ancestry<'a> {
    None,
    #[cfg(feature = "drand-settlement-devnet")]
    Inline,
    Stored(&'a [u8]),
}

#[cfg(feature = "drand-settlement-devnet")]
impl Ancestry<'_> {
    fn inline(enabled: bool) -> Self {
        if enabled {
            Self::Inline
        } else {
            Self::None
        }
    }
}

fn beacon_time(closes_at: i64) -> Result<i64, ProgramError> {
    let buffered = closes_at
        .checked_add(CLOSE_BUFFER)
        .ok_or(LongshotError::Configuration)?;
    if closes_at < QUICKNET_GENESIS {
        return Err(LongshotError::Configuration.into());
    }
    let offset = (buffered - QUICKNET_GENESIS) % QUICKNET_PERIOD;
    buffered
        .checked_add(QUICKNET_PERIOD - offset)
        .ok_or(LongshotError::Configuration.into())
}

#[cfg(feature = "drand-settlement-devnet")]
pub(crate) fn authorize(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
    includes_ancestry: bool,
) -> ProgramResult {
    let (certificate, proof) = Certificate::parse(args)?;
    authorize_close(
        program,
        accounts,
        certificate,
        proof,
        Ancestry::inline(includes_ancestry),
        |certificate, witnesses| certificate.verify(witnesses),
    )
}

#[cfg(feature = "drand-prepared")]
pub(crate) fn authorize_prepared(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [round @ .., cache] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let bytes = cache.try_borrow_data()?;
    let slot = Certificate::slot_from_header(args)?;
    let ranked = crate::epoch_voters::prepared(program, cache, &bytes, slot)?;
    let (certificate, proof) = Certificate::parse_prepared(args, &ranked)?;
    authorize_close(
        program,
        round,
        certificate,
        proof,
        Ancestry::None,
        |certificate, witnesses| certificate.verify_prepared(witnesses, &ranked),
    )
}

#[cfg(feature = "drand-prepared")]
pub(crate) fn authorize_stored(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [round @ .., cache, path, sponsor] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let poll = round.first().ok_or(ProgramError::NotEnoughAccountKeys)?;
    let cache_bytes = cache.try_borrow_data()?;
    let slot = Certificate::slot_from_header(args)?;
    let ranked = crate::epoch_voters::prepared(program, cache, &cache_bytes, slot)?;
    let (certificate, proof) = Certificate::parse_prepared(args, &ranked)?;
    {
        let path_bytes = path.try_borrow_data()?;
        let ancestry = crate::drand_ancestry::read(program, path, sponsor, poll.key, &path_bytes)?;
        authorize_close(
            program,
            round,
            certificate,
            proof,
            Ancestry::Stored(ancestry),
            |certificate, witnesses| certificate.verify_prepared(witnesses, &ranked),
        )?;
    }
    crate::vault_close::close_program_account(path, sponsor)
}

fn authorize_close(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    certificate: Certificate<'_>,
    args: &[u8],
    ancestry: Ancestry<'_>,
    verify: impl FnOnce(&Certificate<'_>, Witnesses<'_>) -> ProgramResult,
) -> ProgramResult {
    let [poll_account, marker, instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let mut poll = read_poll(program, poll_account)?;
    let now = Clock::get()?.unix_timestamp;
    if poll.mode != MODE || poll.status != LOCKED || now >= poll.reveal_deadline {
        return Err(LongshotError::RevealClosed.into());
    }
    release::require_release(program, poll_account.key, &poll, marker)?;
    let close = release::read_release(program, marker)?;
    let (ancestry, args) = match ancestry {
        #[cfg(feature = "drand-settlement-devnet")]
        Ancestry::Inline => certificate.verify_close_ancestry(args, close.closed_slot)?,
        Ancestry::None if certificate.slot == close.closed_slot => (&[][..], args),
        Ancestry::None => return Err(ProgramError::InvalidInstructionData),
        Ancestry::Stored(bytes) => {
            let (verified, trailing) =
                certificate.verify_ancestry(bytes, close.closed_slot, bytes.len())?;
            if !trailing.is_empty() {
                return Err(ProgramError::InvalidInstructionData);
            }
            (verified, args)
        }
    };
    let (witnesses, receipts) = certificate.parse_witnesses(args)?;
    drand_timestamp::check_bound_receipts(
        program,
        instructions,
        receipts,
        certificate.digest(program, &close, ancestry),
        beacon_time(close.closes_at)? as u64,
    )?;
    verify(&certificate, witnesses)?;
    poll.status = AUTHORIZED;
    save_poll(poll_account, &poll)
}

pub(crate) fn open(program: &Pubkey, accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [entrant, poll_account, entry_account] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let &[choice, ref salt @ ..] = args else {
        return Err(ProgramError::InvalidInstructionData);
    };
    let salt = salt
        .try_into()
        .map_err(|_| ProgramError::InvalidInstructionData)?;
    let mut poll = read_poll(program, poll_account)?;
    let now = Clock::get()?.unix_timestamp;
    if poll.mode != MODE || poll.status != AUTHORIZED || now < beacon_time(poll.closes_at)? {
        return Err(LongshotError::RevealClosed.into());
    }
    let mut entry = read_entry(program, entry_account, poll_account.key, entrant.key, MODE)?;
    poll.reveal(now, poll_account.key, &mut entry, choice, salt)?;
    save_poll(poll_account, &poll)?;
    save(entry_account, &entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reveal_uses_the_first_beacon_after_a_full_close_buffer() {
        for seconds in 0..12 {
            let close = QUICKNET_GENESIS + seconds;
            let reveal = beacon_time(close).unwrap();
            assert!((46..=48).contains(&(reveal - close)));
            assert_eq!((reveal - QUICKNET_GENESIS) % QUICKNET_PERIOD, 0);
        }
    }
}
