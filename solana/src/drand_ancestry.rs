use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint::ProgramResult,
    program_error::ProgramError, pubkey::Pubkey, sysvar::Sysvar,
};

use crate::{
    create_pda,
    drand_finality::MAX_STORED_ANCESTRY_BYTES,
    drand_settlement::LOCKED,
    read_poll,
    vault_close::{close_program_account, require_rent_sponsor},
    vault_round::MODE,
};

const TAG: &[u8; 8] = b"LSANC002";
const HEADER: usize = 76;
const CHUNK: usize = 2_400;
const INVALID: ProgramError = ProgramError::InvalidAccountData;
const SEED: &[u8] = b"drand-ancestry";

fn header(program: &Pubkey, buffer: &AccountInfo<'_>) -> ProgramResult {
    if buffer.owner != program || buffer.executable || !buffer.is_writable {
        return Err(INVALID);
    }
    Ok(())
}

pub(crate) fn store(program: &Pubkey, accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [poll_account, sponsor, buffer, system] = accounts else {
        return Err(INVALID);
    };
    require_rent_sponsor(sponsor)?;
    let (length, first) = args.split_at_checked(2).ok_or(INVALID)?;
    let length = usize::from(u16::from_le_bytes(length.try_into().unwrap()));
    if !(1..=MAX_STORED_ANCESTRY_BYTES).contains(&length) || first.len() != length.min(CHUNK) {
        return Err(INVALID);
    }
    let poll = read_poll(program, poll_account)?;
    if poll.mode != MODE
        || poll.status != LOCKED
        || poll.entry_count < 3
        || Clock::get()?.unix_timestamp >= poll.reveal_deadline
    {
        return Err(INVALID);
    }
    let seeds = [SEED, poll_account.key.as_ref(), sponsor.key.as_ref()];
    let (address, bump) = Pubkey::find_program_address(&seeds, program);
    if buffer.key != &address || !buffer.is_writable {
        return Err(INVALID);
    }
    create_pda(
        program,
        sponsor,
        buffer,
        system,
        HEADER + length,
        &[seeds[0], seeds[1], seeds[2], &[bump]],
    )?;
    let mut data = buffer.try_borrow_mut_data()?;
    data[..8].copy_from_slice(TAG);
    data[8..40].copy_from_slice(sponsor.key.as_ref());
    data[40..72].copy_from_slice(poll_account.key.as_ref());
    data[72..74].copy_from_slice(&(first.len() as u16).to_le_bytes());
    data[HEADER..HEADER + first.len()].copy_from_slice(first);
    Ok(())
}

fn check_stored(
    program: &Pubkey,
    buffer: &AccountInfo<'_>,
    sponsor: &AccountInfo<'_>,
    poll: &Pubkey,
    data: &[u8],
) -> Result<usize, ProgramError> {
    header(program, buffer)?;
    let (header, ancestry) = data.split_at_checked(HEADER).ok_or(INVALID)?;
    if &header[..8] != TAG
        || &header[8..40] != sponsor.key.as_ref()
        || !sponsor.is_writable
        || &header[40..72] != poll.as_ref()
        || !(1..=MAX_STORED_ANCESTRY_BYTES).contains(&ancestry.len())
        || header[74..76] != [0, 0]
    {
        return Err(INVALID);
    }
    let written = usize::from(u16::from_le_bytes(header[72..74].try_into().unwrap()));
    if written != ancestry.len().min(CHUNK) && written != ancestry.len() {
        return Err(INVALID);
    }
    Ok(written)
}

pub(crate) fn append(program: &Pubkey, accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [poll, buffer, sponsor] = accounts else {
        return Err(INVALID);
    };
    require_rent_sponsor(sponsor)?;
    let mut data = buffer.try_borrow_mut_data()?;
    let written = check_stored(program, buffer, sponsor, poll.key, &data)?;
    let length = data.len() - HEADER;
    if length <= CHUNK || args.len() != length - CHUNK {
        return Err(INVALID);
    }
    if written == length {
        return if &data[HEADER + CHUNK..] == args {
            Ok(())
        } else {
            Err(INVALID)
        };
    }
    data[HEADER + CHUNK..].copy_from_slice(args);
    data[72..74].copy_from_slice(&(length as u16).to_le_bytes());
    Ok(())
}

pub(crate) fn read<'a>(
    program: &Pubkey,
    buffer: &AccountInfo<'_>,
    sponsor: &AccountInfo<'_>,
    poll: &Pubkey,
    data: &'a [u8],
) -> Result<&'a [u8], ProgramError> {
    let written = check_stored(program, buffer, sponsor, poll, data)?;
    let ancestry = &data[HEADER..];
    if written != ancestry.len() {
        return Err(INVALID);
    }
    Ok(ancestry)
}

pub(crate) fn reclaim(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [poll, buffer, sponsor] = accounts else {
        return Err(INVALID);
    };
    if !args.is_empty() {
        return Err(INVALID);
    }
    require_rent_sponsor(sponsor)?;
    check_stored(
        program,
        buffer,
        sponsor,
        poll.key,
        &buffer.try_borrow_data()?,
    )?;
    close_program_account(buffer, sponsor)
}
