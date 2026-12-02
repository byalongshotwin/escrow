use crate::{
    read_entry, read_poll, require_key,
    series::SPONSORED_POLL_SPACE,
    signer,
    vault_close::{
        close_program_account, read_compact, record_prune, ARCHIVABLE_POLL_SPACE,
        COMPACT_POLL_SPACE,
    },
    vault_payout::claimed_count,
    vault_round::{MODE, NETWORK_ENTRY_SPACE, VAULT_ENTRY_PROTOTYPE_SPACE, VAULT_ENTRY_SPACE},
    LongshotError, REFUNDED, SETTLED,
};
use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, program_error::ProgramError,
    pubkey::Pubkey,
};

pub(crate) fn prune(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    let [poll_account, entrant, entry_account, recipient] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (all_claimed, archivable_entry_count) = match poll_account.data_len() {
        ARCHIVABLE_POLL_SPACE | COMPACT_POLL_SPACE => {
            let compact = read_compact(program, poll_account)?;
            (
                true,
                (poll_account.data_len() == ARCHIVABLE_POLL_SPACE).then_some(compact.entry_count),
            )
        }
        SPONSORED_POLL_SPACE => {
            read_poll(program, poll_account)?;
            return Err(LongshotError::TooEarly.into());
        }
        _ => {
            let poll = read_poll(program, poll_account)?;
            if poll.mode != MODE {
                return Err(LongshotError::Configuration.into());
            }
            if !matches!(poll.status, SETTLED | REFUNDED) {
                return Err(LongshotError::TooEarly.into());
            }
            (claimed_count(poll_account)? == poll.entry_count, None)
        }
    };
    if ![VAULT_ENTRY_SPACE, NETWORK_ENTRY_SPACE].contains(&entry_account.data_len())
        || entry_account.key == recipient.key
        || !entry_account.is_writable
        || !recipient.is_writable
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    let entry = read_entry(program, entry_account, poll_account.key, entrant.key, MODE)?;
    if !entry.claimed || !all_claimed {
        return Err(LongshotError::TooEarly.into());
    }
    let payer = Pubkey::new_from_array(
        entry_account.try_borrow_data()?[VAULT_ENTRY_PROTOTYPE_SPACE..VAULT_ENTRY_SPACE]
            .try_into()
            .unwrap(),
    );
    require_key(recipient, &payer)?;
    signer(recipient)?;
    if let Some(count) = archivable_entry_count {
        record_prune(poll_account, count)?;
    }

    // The canonical PDA cannot accept a fresh stake in a finalized round.
    // Clear the bytes and owner so a later instruction cannot use the claim again.
    close_program_account(entry_account, recipient)
}
