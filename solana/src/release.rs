use crate::{
    create_pda, read_poll, require_key, save, series::SPONSORED_POLL_SPACE, signer,
    vault_close::require_rent_sponsor, vault_round, LongshotError, Poll, LOCKED, OPEN,
};
use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint::ProgramResult,
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::Sysvar,
};
use solana_system_interface::program as system_program;

pub const SEED: &[u8] = b"reveal-release";
pub const MAGIC: [u8; 8] = *b"LSHREL01";
pub const SPACE: usize = 72;
pub const SPONSORED_SPACE: usize = SPACE + 32;

// An immutable record of the closed round. Independent key services can
// require its existence in finalized state before releasing any choices.
#[derive(BorshDeserialize, BorshSerialize, Debug, PartialEq, Eq)]
pub struct Release {
    pub magic: [u8; 8],
    pub poll: [u8; 32],
    pub closes_at: i64,
    pub total: u64,
    pub entry_count: u64,
    pub closed_slot: u64,
}

pub(crate) fn read_release(
    program: &Pubkey,
    account: &AccountInfo<'_>,
) -> Result<Release, LongshotError> {
    if account.owner != program || ![SPACE, SPONSORED_SPACE].contains(&account.data_len()) {
        return Err(LongshotError::InvalidAccount);
    }
    let data = account
        .try_borrow_data()
        .map_err(|_| LongshotError::InvalidAccount)?;
    Release::try_from_slice(&data[..SPACE]).map_err(|_| LongshotError::InvalidAccount)
}

pub(crate) fn sponsor_for_close(
    program: &Pubkey,
    poll_address: &Pubkey,
    poll: &Poll,
    account: &AccountInfo<'_>,
) -> Result<Option<Pubkey>, ProgramError> {
    let expected = Pubkey::find_program_address(&[SEED, poll_address.as_ref()], program).0;
    require_key(account, &expected)?;
    if account.owner == &system_program::ID && account.data_is_empty() {
        return Ok(None);
    }
    if account.data_len() != SPONSORED_SPACE {
        return Err(LongshotError::InvalidAccount.into());
    }
    require_release(program, poll_address, poll, account)?;
    let data = account.try_borrow_data()?;
    Ok(Some(Pubkey::new_from_array(
        data[SPACE..].try_into().unwrap(),
    )))
}

pub fn require_release(
    program: &Pubkey,
    poll_address: &Pubkey,
    poll: &Poll,
    release_account: &AccountInfo<'_>,
) -> ProgramResult {
    let expected = Pubkey::find_program_address(&[SEED, poll_address.as_ref()], program).0;
    require_key(release_account, &expected)?;
    let record = read_release(program, release_account)?;
    if record.magic != MAGIC
        || record.poll != poll_address.to_bytes()
        || record.closes_at != poll.closes_at
        || record.total != poll.total
        || record.entry_count != poll.entry_count
        || record.entry_count < 3
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(())
}

pub fn mark_closed(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    let mut iter = accounts.iter();
    let payer = next_account_info(&mut iter)?;
    let poll_account = next_account_info(&mut iter)?;
    let release_account = next_account_info(&mut iter)?;
    let system = next_account_info(&mut iter)?;
    signer(payer)?;
    require_key(system, &system_program::ID)?;
    let poll = read_poll(program, poll_account)?;
    let (address, bump) = Pubkey::find_program_address(&[SEED, poll_account.key.as_ref()], program);
    require_key(release_account, &address)?;
    let clock = Clock::get()?;
    let mut record = Release {
        magic: MAGIC,
        poll: poll_account.key.to_bytes(),
        closes_at: poll.closes_at,
        total: poll.total,
        entry_count: poll.entry_count,
        closed_slot: clock.slot,
    };

    if release_account.owner == program {
        let existing = read_release(program, release_account)?;
        record.closed_slot = existing.closed_slot;
        return if record == existing {
            Ok(())
        } else {
            Err(LongshotError::InvalidAccount.into())
        };
    }
    if !matches!(poll.mode, 0 | vault_round::MODE) || poll.entry_count < 3 || poll.total == 0 {
        return Err(LongshotError::Configuration.into());
    }
    if clock.unix_timestamp < poll.closes_at {
        return Err(LongshotError::TooEarly.into());
    }
    if poll.status != OPEN || clock.unix_timestamp >= poll.reveal_deadline {
        return Err(LongshotError::RevealClosed.into());
    }
    if poll.mode == vault_round::MODE && !poll_account.is_writable {
        return Err(ProgramError::InvalidArgument);
    }
    let sponsored = poll_account.data_len() == SPONSORED_POLL_SPACE;
    if sponsored {
        require_rent_sponsor(payer)?;
    }
    create_pda(
        program,
        payer,
        release_account,
        system,
        if sponsored { SPONSORED_SPACE } else { SPACE },
        &[SEED, poll_account.key.as_ref(), &[bump]],
    )?;
    save(release_account, &record)?;
    if sponsored {
        release_account.try_borrow_mut_data()?[SPACE..].copy_from_slice(payer.key.as_ref());
    }
    if poll.mode == vault_round::MODE {
        let mut locked = poll;
        locked.status = LOCKED;
        crate::save_poll(poll_account, &locked)?;
    }
    Ok(())
}
