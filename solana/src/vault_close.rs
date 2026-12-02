use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint::ProgramResult, hash::hashv,
    program::invoke_signed, program_error::ProgramError, program_pack::Pack, pubkey::Pubkey,
    rent::Rent, sysvar::Sysvar,
};
use solana_system_interface::program as system_program;
use spl_token::state::Account as TokenAccount;

#[cfg(not(feature = "direct-treasury"))]
use crate::vault::read_vault;
use crate::{
    checked, read_poll,
    release::sponsor_for_close,
    require_ata, require_key, require_mint, save,
    series::{advance_closed_floor, RoundMeta, ROUND_SEED, SPONSORED_POLL_SPACE},
    signer, transfer,
    vault_payout::{claimed_count, read_fee_config},
    LongshotError, POLL_CLAIM_COUNT_OFFSET, POLL_SPACE, REFUNDED, SETTLED,
};

const CLOSED_STATE_DOMAIN: &[u8] = b"longshot:v1:closed-state";
pub const COMPACT_POLL_SPACE: usize = 194;
pub const ARCHIVABLE_POLL_SPACE: usize = COMPACT_POLL_SPACE + 8;
pub const COMPACT_POLL_KIND: u8 = 8;

#[derive(BorshDeserialize, BorshSerialize, Debug, PartialEq, Eq)]
pub struct CompactPoll {
    pub kind: u8,
    pub series: [u8; 32],
    pub index: u64,
    pub closes_at: i64,
    pub status: u8,
    pub total: u64,
    pub stakes: [u64; 6],
    pub entry_count: u64,
    pub reveal_count: u64,
    pub terminal_slot: u64,
    pub active_state_hash: [u8; 32],
    pub receipt_digest: [u8; 32],
}

pub(crate) fn read_compact(
    program: &Pubkey,
    account: &AccountInfo<'_>,
) -> Result<CompactPoll, ProgramError> {
    if account.owner != program
        || ![COMPACT_POLL_SPACE, ARCHIVABLE_POLL_SPACE].contains(&account.data_len())
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    let record = CompactPoll::try_from_slice(&account.try_borrow_data()?[..COMPACT_POLL_SPACE])
        .map_err(|_| LongshotError::InvalidAccount)?;
    if record.kind != COMPACT_POLL_KIND || !matches!(record.status, SETTLED | REFUNDED) {
        return Err(LongshotError::InvalidAccount.into());
    }
    let index = record.index.to_le_bytes();
    let (expected, _) =
        Pubkey::find_program_address(&[ROUND_SEED, &record.series, &index], program);
    require_key(account, &expected)?;
    Ok(record)
}

fn pruned_count(data: &[u8]) -> u64 {
    u64::from_le_bytes(
        data[COMPACT_POLL_SPACE..ARCHIVABLE_POLL_SPACE]
            .try_into()
            .unwrap(),
    )
}

pub(crate) fn record_prune(account: &AccountInfo<'_>, entry_count: u64) -> ProgramResult {
    if !account.is_writable {
        return Err(LongshotError::InvalidAccount.into());
    }
    let mut data = account.try_borrow_mut_data()?;
    let next = checked(
        pruned_count(&data)
            .checked_add(1)
            .filter(|count| *count <= entry_count),
    )?;
    data[COMPACT_POLL_SPACE..ARCHIVABLE_POLL_SPACE].copy_from_slice(&next.to_le_bytes());
    Ok(())
}

fn active_state_hash(program: &Pubkey, poll: &Pubkey, data: &[u8]) -> [u8; 32] {
    hashv(&[CLOSED_STATE_DOMAIN, program.as_ref(), poll.as_ref(), data]).to_bytes()
}

pub(crate) fn require_rent_sponsor(account: &AccountInfo<'_>) -> ProgramResult {
    if !account.is_writable || account.owner != &system_program::ID || !account.data_is_empty() {
        return Err(LongshotError::InvalidAccount.into());
    }
    signer(account)
}

pub(crate) fn close_program_account(
    account: &AccountInfo<'_>,
    recipient: &AccountInfo<'_>,
) -> ProgramResult {
    if account.key == recipient.key || !account.is_writable || !recipient.is_writable {
        return Err(LongshotError::InvalidAccount.into());
    }
    let balance = checked(recipient.lamports().checked_add(account.lamports()))?;
    **recipient.try_borrow_mut_lamports()? = balance;
    **account.try_borrow_mut_lamports()? = 0;
    account.realloc(0, false)?;
    account.assign(&system_program::ID);
    Ok(())
}

fn finish_escrow<'a>(
    accounts: [&AccountInfo<'a>; 7],
    seeds: &[&[u8]],
    canonical_proofs: &[AccountInfo<'_>],
) -> ProgramResult {
    let [poll, sponsor, escrow, treasury_ata, mint, token, treasury] = accounts;
    require_ata(escrow, poll.key)?;
    #[cfg(not(feature = "direct-treasury"))]
    {
        if !canonical_proofs.is_empty() {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        require_ata(treasury_ata, treasury.key)?;
    }
    let excess = TokenAccount::unpack(&escrow.try_borrow_data()?)?.amount;
    #[cfg(feature = "direct-treasury")]
    crate::vault_payout::require_destinations(poll.owner, &[(treasury_ata, treasury.key, excess)], canonical_proofs)?;

    // The round already paid every claim in full. Tokens left here are unsolicited
    // deposits, never added to the pool. Sweep them to the pinned treasury so a
    // third party cannot block rent recovery with a token transfer.
    if excess > 0 {
        transfer(escrow, mint, treasury_ata, poll, token, excess, Some(seeds))?;
    }
    #[cfg(feature = "direct-treasury")]
    let close = crate::escrow_cpi::close_account(token.key, escrow.key, sponsor.key, poll.key)?;
    #[cfg(not(feature = "direct-treasury"))]
    let close =
        spl_token::instruction::close_account(token.key, escrow.key, sponsor.key, poll.key, &[])?;
    invoke_signed(
        &close,
        &[escrow.clone(), sponsor.clone(), poll.clone(), token.clone()],
        &[seeds],
    )
}

pub(crate) fn compact(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let receipt_digest: [u8; 32] = args
        .get(..32)
        .ok_or(ProgramError::InvalidInstructionData)?
        .try_into()
        .unwrap();
    let (space, snapshot) = match &args[32..] {
        [] => (COMPACT_POLL_SPACE, None),
        [1] => (ARCHIVABLE_POLL_SPACE, None),
        [1, active @ ..] if active.len() == SPONSORED_POLL_SPACE => {
            (ARCHIVABLE_POLL_SPACE, Some(active))
        }
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    let [poll_account, sponsor, escrow, marker, marker_sponsor, fees, treasury, treasury_ata, mint, token, canonical_proofs @ ..] =
        accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !poll_account.is_writable
        || poll_account.data_len() != SPONSORED_POLL_SPACE
        || receipt_digest == [0; 32]
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    let poll = read_poll(program, poll_account)?;
    if !matches!(poll.status, SETTLED | REFUNDED)
        || poll.entry_count == 0
        || claimed_count(poll_account)? != poll.entry_count
    {
        return Err(LongshotError::TooEarly.into());
    }
    let (round, active_state_hash) = {
        let data = poll_account.try_borrow_data()?;
        if snapshot.is_some_and(|active| active != &data[..]) {
            return Err(LongshotError::InvalidAccount.into());
        }
        let round = RoundMeta::decode(&data).ok_or(LongshotError::InvalidAccount)?;
        let original =
            Pubkey::new_from_array(data[POLL_SPACE..SPONSORED_POLL_SPACE].try_into().unwrap());
        require_key(sponsor, &original)?;
        let hash = active_state_hash(program, poll_account.key, &data);
        (round, hash)
    };
    require_rent_sponsor(sponsor)?;
    let close_marker = sponsor_for_close(program, poll_account.key, &poll, marker)?;
    require_key(marker_sponsor, &close_marker.unwrap_or(*sponsor.key))?;
    let fee_config = read_fee_config(program, fees)?;
    require_key(treasury, &Pubkey::new_from_array(fee_config.treasury))?;
    #[cfg(not(feature = "direct-treasury"))]
    read_vault(program, treasury)?;
    require_mint(mint, token)?;

    let index = round.index.to_le_bytes();
    let bump = [poll.bump];
    let seeds = [ROUND_SEED, round.series.as_ref(), &index, &bump];
    finish_escrow(
        [
            poll_account,
            sponsor,
            escrow,
            treasury_ata,
            mint,
            token,
            treasury,
        ],
        &seeds,
        canonical_proofs,
    )?;
    if close_marker.is_some() {
        close_program_account(marker, marker_sponsor)?;
    }

    let minimum = Rent::get()?.minimum_balance(space);
    let excess = checked(poll_account.lamports().checked_sub(minimum))?;
    let sponsor_balance = checked(sponsor.lamports().checked_add(excess))?;
    **sponsor.try_borrow_mut_lamports()? = sponsor_balance;
    **poll_account.try_borrow_mut_lamports()? = minimum;
    poll_account.realloc(space, false)?;
    // Shrinking preserves the first bytes of the former Poll. The new counter
    // occupies that old prefix, so explicitly initialize it before any prune.
    if space == ARCHIVABLE_POLL_SPACE {
        poll_account.try_borrow_mut_data()?[COMPACT_POLL_SPACE..space].fill(0);
    }
    save(
        poll_account,
        &CompactPoll {
            kind: COMPACT_POLL_KIND,
            series: round.series.to_bytes(),
            index: round.index,
            closes_at: poll.closes_at,
            status: poll.status,
            total: poll.total,
            stakes: poll.stakes,
            entry_count: poll.entry_count,
            reveal_count: poll.reveal_count,
            terminal_slot: Clock::get()?.slot,
            active_state_hash,
            receipt_digest,
        },
    )
}

pub(crate) fn close_archived(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    if args.len() != 32 + SPONSORED_POLL_SPACE {
        return Err(ProgramError::InvalidInstructionData);
    }
    let [poll, series, sponsor] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if !poll.is_writable || poll.data_len() != ARCHIVABLE_POLL_SPACE {
        return Err(LongshotError::InvalidAccount.into());
    }
    let compact = read_compact(program, poll)?;
    if Clock::get()?.unix_timestamp < compact.closes_at {
        return Err(LongshotError::TooEarly.into());
    }
    let data = poll.try_borrow_data()?;
    if compact.entry_count == 0 || pruned_count(&data) != compact.entry_count {
        return Err(LongshotError::TooEarly.into());
    }
    drop(data);

    // The transaction carries the same paid snapshot and receipt commitment
    // after account deletion. The archived bytes cannot change the rent payee.
    let (receipt, active) = args.split_at(32);
    if receipt != compact.receipt_digest
        || active_state_hash(program, poll.key, active) != compact.active_state_hash
        || u64::from_le_bytes(
            active[POLL_CLAIM_COUNT_OFFSET..POLL_SPACE]
                .try_into()
                .unwrap(),
        ) != compact.entry_count
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    let original =
        Pubkey::new_from_array(active[POLL_SPACE..SPONSORED_POLL_SPACE].try_into().unwrap());
    require_key(sponsor, &original)?;
    require_rent_sponsor(sponsor)?;
    require_key(series, &Pubkey::new_from_array(compact.series))?;
    advance_closed_floor(program, series, compact.index)?;
    close_program_account(poll, sponsor)
}
