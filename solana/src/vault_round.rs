use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_program::{
    account_info::AccountInfo,
    clock::Clock,
    entrypoint::ProgramResult,
    hash::{hash, hashv},
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::Sysvar,
};

use crate::{
    checked, create_pda,
    passkey::verify_passkey,
    read_poll, require_ata, require_key, require_mint, save, save_poll,
    series::{ROUND_SEED, SPONSORED_POLL_SPACE}, vault_payout::read_fee_config, POLL_SPACE,
    series::RoundMeta,
    signer, transfer,
    vault::{read_vault, transfer_from_vault},
    Entry, LongshotError, ENTRY_KIND, ENTRY_SPACE, UNREVEALED, USDC_MINT,
};

pub const MODE: u8 = 2;
pub const FUND_TAG: u8 = 13;
pub const WALLET_FUND_TAG: u8 = 25;
pub const ENVELOPE_LEN: usize = 305;
pub const VAULT_ENTRY_PROTOTYPE_SPACE: usize = ENTRY_SPACE + 32;
pub const VAULT_ENTRY_SPACE: usize = VAULT_ENTRY_PROTOTYPE_SPACE + 32;
pub const NETWORK_ENTRY_SPACE: usize = VAULT_ENTRY_SPACE + 8;
pub const NETWORK_SETTLE_TAG: u8 = 30;
pub const NETWORK_COST_ENABLED: u64 = 1 << 63;
pub const NETWORK_COST_SHIFT: u32 = 21;
const NETWORK_COST_CAP: u64 = 20_000;
const STAKE_FIELDS_LEN: usize = 56;
const ENVELOPE_VERSION: u8 = 1;
const ACTIVATION_COUNT: u64 = 3;
const POOL_ACCOUNT_INDEX: usize = 3;
const STAKE_DOMAIN: &[u8] = b"longshot:v2:stake";

pub fn stake_challenge(
    program: &Pubkey,
    vault: &Pubkey,
    poll: &Pubkey,
    amount: u64,
    commitment: &[u8; 32],
    envelope_digest: &[u8; 32],
    nonce: u64,
    expires_at: i64,
) -> [u8; 32] {
    hashv(&[
        STAKE_DOMAIN,
        program.as_ref(),
        USDC_MINT.as_ref(),
        vault.as_ref(),
        poll.as_ref(),
        &amount.to_le_bytes(),
        commitment,
        envelope_digest,
        &nonce.to_le_bytes(),
        &expires_at.to_le_bytes(),
    ])
    .to_bytes()
}

fn require_activation_batch(
    program: &Pubkey,
    sysvar: &AccountInfo<'_>,
    poll: &Pubkey,
    confirmed: u64,
) -> ProgramResult {
    if confirmed >= ACTIVATION_COUNT {
        return Ok(());
    }
    // The first two sysvar bytes give the number of top-level instructions.
    // The verifier checked the current instruction and the real sysvar ID.
    let count = {
        let data = sysvar.try_borrow_data()?;
        let header = data.get(..2).ok_or(ProgramError::InvalidInstructionData)?;
        usize::from(u16::from_le_bytes([header[0], header[1]]))
    };
    let current = usize::from(load_current_index_checked(sysvar)?);
    let expected = ACTIVATION_COUNT - confirmed - 1;
    let mut matching = 0;
    for index in current + 1..count {
        let instruction = load_instruction_at_checked(index, sysvar)?;
        if instruction.program_id == *program
            && instruction.data.first() == Some(&FUND_TAG)
            && instruction
                .accounts
                .get(POOL_ACCOUNT_INDEX)
                .map(|account| account.pubkey)
                == Some(*poll)
        {
            matching += 1;
            if matching > expected {
                return Err(LongshotError::ActivationRequiresThree.into());
            }
        }
    }
    if matching != expected {
        return Err(LongshotError::ActivationRequiresThree.into());
    }
    Ok(())
}

pub(crate) fn fund_from_vault(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [payer, vault_account, source, poll_account, entry_account, escrow, mint, token, system, instructions] =
        accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() <= STAKE_FIELDS_LEN + ENVELOPE_LEN {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (envelope, client_data_json) = args[STAKE_FIELDS_LEN..].split_at(ENVELOPE_LEN);
    if envelope[0] != ENVELOPE_VERSION {
        return Err(ProgramError::InvalidInstructionData);
    }
    let envelope_digest = hash(envelope).to_bytes();
    let amount = u64::from_le_bytes(args[..8].try_into().unwrap());
    let commitment: [u8; 32] = args[8..40].try_into().unwrap();
    let nonce = u64::from_le_bytes(args[40..48].try_into().unwrap());
    let expires_at = i64::from_le_bytes(args[48..56].try_into().unwrap());
    let now = Clock::get()?.unix_timestamp;
    if expires_at <= now {
        return Err(LongshotError::StakeApprovalExpired.into());
    }
    signer(payer)?;
    let mut poll = read_poll(program, poll_account)?;
    if poll.mode != MODE || poll.network_cost_enabled() {
        return Err(LongshotError::Configuration.into());
    }
    let confirmed = poll.entry_count;
    poll.accept(now, amount)?;
    if let Some(round) = RoundMeta::decode(&poll_account.try_borrow_data()?) {
        round.validate_amount(amount)?;
    }
    let mut vault = read_vault(program, vault_account)?;
    if nonce != vault.nonce {
        return Err(LongshotError::VaultNonceMismatch.into());
    }
    require_mint(mint, token)?;
    require_ata(source, vault_account.key)?;
    require_ata(escrow, poll_account.key)?;
    let entry_seeds = [
        b"entry".as_slice(),
        poll_account.key.as_ref(),
        vault_account.key.as_ref(),
    ];
    let (address, bump) = Pubkey::find_program_address(&entry_seeds, program);
    require_key(entry_account, &address)?;
    let challenge = stake_challenge(
        program,
        vault_account.key,
        poll_account.key,
        amount,
        &commitment,
        &envelope_digest,
        nonce,
        expires_at,
    );
    verify_passkey(
        program,
        instructions,
        &vault.key,
        &vault.rp_id_hash,
        &vault.origin_hash,
        &challenge,
        client_data_json,
    )?;
    require_activation_batch(program, instructions, poll_account.key, confirmed)?;

    // Each slot has a different entry PDA. Any duplicate or any insufficient
    // balance makes Solana roll the whole activation back.
    let seeds = [entry_seeds[0], entry_seeds[1], entry_seeds[2], &[bump]];
    create_pda(
        program,
        payer,
        entry_account,
        system,
        VAULT_ENTRY_SPACE,
        &seeds,
    )?;
    transfer_from_vault(&vault, source, mint, escrow, vault_account, token, amount)?;
    vault.nonce = checked(vault.nonce.checked_add(1))?;
    save(vault_account, &vault)?;
    save_funded_entry(poll_account, entry_account, &poll, vault_account.key, payer.key, amount, commitment, &envelope_digest)
}

#[cfg(feature = "verifiable-wallet-seal")]
fn verifiable_seal_digest(envelope: &[u8], commitment: &[u8; 32]) -> Result<[u8; 32], ProgramError> {
    if envelope.len() != ENVELOPE_LEN || envelope[0] != 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let digest = hash(envelope).to_bytes();
    if digest != *commitment {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(digest)
}

pub(crate) fn fund_from_wallet(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [payer, wallet, source, poll_account, entry_account, escrow, mint, token, system] = accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (fields, enabled) = match args.len() {
        size if size == 40 + ENVELOPE_LEN => (args, false),
        size if size == 41 + ENVELOPE_LEN && args[size - 1] == 1 => (&args[..size - 1], true),
        _ => return Err(ProgramError::InvalidInstructionData),
    };
    #[cfg(not(feature = "verifiable-wallet-seal"))]
    if fields[40] != ENVELOPE_VERSION {
        return Err(ProgramError::InvalidInstructionData);
    }
    let commitment: [u8; 32] = fields[8..40].try_into().unwrap();
    #[cfg(feature = "verifiable-wallet-seal")]
    let envelope_digest = verifiable_seal_digest(&fields[40..], &commitment)?;
    signer(wallet)?;
    crate::vault_close::require_rent_sponsor(payer)?;
    let mut poll = read_poll(program, poll_account)?;
    if enabled != poll.network_cost_enabled() {
        return Err(LongshotError::Configuration.into());
    }
    let round = {
        let data = poll_account.try_borrow_data()?;
        if enabled || cfg!(feature = "verifiable-wallet-seal") {
            require_round_sponsor(&data, payer.key)?;
        }
        RoundMeta::decode(&data)
            .filter(|round| poll.mode == MODE && poll.nonce == round.index)
            .ok_or(LongshotError::Configuration)?
    };
    let amount = u64::from_le_bytes(args[..8].try_into().unwrap());
    round.validate_amount(amount)?;
    poll.accept(Clock::get()?.unix_timestamp, amount)?;
    require_mint(mint, token)?;
    require_ata(source, wallet.key)?;
    require_ata(escrow, poll_account.key)?;
    let entry_seeds = [b"entry".as_slice(), poll_account.key.as_ref(), wallet.key.as_ref()];
    let (entry, bump) = Pubkey::find_program_address(&entry_seeds, program);
    require_key(entry_account, &entry)?;
    let space = if enabled { NETWORK_ENTRY_SPACE } else { VAULT_ENTRY_SPACE };
    create_pda(program, payer, entry_account, system, space,
        &[entry_seeds[0], entry_seeds[1], entry_seeds[2], &[bump]])?;
    transfer(source, mint, escrow, wallet, token, amount, None)?;
    #[cfg(not(feature = "verifiable-wallet-seal"))]
    let envelope_digest = hash(&fields[40..]).to_bytes();
    save_funded_entry(poll_account, entry_account, &poll, wallet.key, payer.key, amount,
        commitment, &envelope_digest)
}

fn save_funded_entry(
    poll_account: &AccountInfo<'_>,
    entry_account: &AccountInfo<'_>,
    poll: &crate::Poll,
    owner: &Pubkey,
    sponsor: &Pubkey,
    amount: u64,
    commitment: [u8; 32],
    envelope_digest: &[u8; 32],
) -> ProgramResult {
    save_poll(poll_account, poll)?;
    save(
        entry_account,
        &Entry {
            kind: ENTRY_KIND,
            poll: poll_account.key.to_bytes(),
            wallet: owner.to_bytes(),
            commitment,
            amount,
            choice: UNREVEALED,
            revealed_offset: 0,
            claimed: false,
        },
    )?;
    let mut data = entry_account.try_borrow_mut_data()?;
    data[ENTRY_SPACE..VAULT_ENTRY_PROTOTYPE_SPACE].copy_from_slice(envelope_digest);
    data[VAULT_ENTRY_PROTOTYPE_SPACE..VAULT_ENTRY_SPACE].copy_from_slice(sponsor.as_ref());
    if poll.network_cost_enabled() {
        let offset = checked(poll.total.checked_sub(amount))?;
        data[VAULT_ENTRY_SPACE..NETWORK_ENTRY_SPACE].copy_from_slice(&offset.to_le_bytes());
    }
    Ok(())
}

fn require_round_sponsor(data: &[u8], payer: &Pubkey) -> ProgramResult {
    let sponsor = data.get(POLL_SPACE..SPONSORED_POLL_SPACE).ok_or(LongshotError::Configuration)?;
    if sponsor != payer.as_ref() {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(())
}

pub(crate) fn settle_network_cost(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [poll_account, payer, escrow, fees, treasury, treasury_ata, mint, token, canonical_proofs @ ..] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    #[cfg(not(feature = "direct-treasury"))]
    if !canonical_proofs.is_empty() {
        return Err(ProgramError::NotEnoughAccountKeys);
    }
    let cost = u64::from_le_bytes(args.try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
    let mut poll = read_poll(program, poll_account)?;
    if !poll.accepts_settlement() || !poll.network_cost_enabled() || poll.entry_count < ACTIVATION_COUNT ||
        cost > NETWORK_COST_CAP || poll_account.data_len() != SPONSORED_POLL_SPACE
    {
        return Err(LongshotError::Configuration.into());
    }
    let metadata = {
        let data = poll_account.try_borrow_data()?;
        require_round_sponsor(&data, payer.key)?;
        RoundMeta::decode(&data).ok_or(LongshotError::Configuration)?
    };
    crate::vault_close::require_rent_sponsor(payer)?;
    poll.settle(Clock::get()?.unix_timestamp)?;
    #[cfg(feature = "direct-treasury")]
    {
        let config = read_fee_config(program, fees)?;
        require_key(treasury, &Pubkey::new_from_array(config.treasury))?;
        crate::vault_payout::require_destinations(program, &[(treasury_ata, treasury.key, cost)], canonical_proofs)?;
    }
    if cost > 0 {
        #[cfg(not(feature = "direct-treasury"))]
        {
            let config = read_fee_config(program, fees)?;
            require_key(treasury, &Pubkey::new_from_array(config.treasury))?;
            require_ata(treasury_ata, treasury.key)?;
        }
        require_ata(escrow, poll_account.key)?;
        require_mint(mint, token)?;
        let index = metadata.index.to_le_bytes();
        let bump = [poll.bump];
        transfer(escrow, mint, treasury_ata, poll_account, token, cost,
            Some(&[ROUND_SEED, metadata.series.as_ref(), &index, &bump]))?;
    }
    poll.target |= cost << NETWORK_COST_SHIFT;
    save_poll(poll_account, &poll)
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_instructions_sysvar::{
        construct_instructions_data, store_current_index_checked, ID,
    };
    #[allow(deprecated)]
    use solana_program::sysvar::instructions::{BorrowedAccountMeta, BorrowedInstruction};

    #[cfg(feature = "verifiable-wallet-seal")]
    #[test]
    fn verifiable_seal_commits_to_the_exact_versioned_wallet_envelope() {
        let mut envelope = [0u8; ENVELOPE_LEN];
        envelope[0] = 2;
        let digest = hash(&envelope).to_bytes();
        assert_eq!(verifiable_seal_digest(&envelope, &digest), Ok(digest));
        assert!(verifiable_seal_digest(&envelope[..ENVELOPE_LEN - 1], &digest).is_err());
        envelope[ENVELOPE_LEN - 1] = 1;
        assert!(verifiable_seal_digest(&envelope, &digest).is_err());
        envelope[0] = 1;
        assert!(verifiable_seal_digest(&envelope, &hash(&envelope).to_bytes()).is_err());
    }

    #[allow(deprecated)]
    fn check_gate(
        program: &Pubkey,
        poll: &Pubkey,
        confirmed: u64,
        current: u16,
        slots: &[(&Pubkey, u8, &Pubkey)],
    ) -> ProgramResult {
        let data: Vec<_> = slots.iter().map(|(_, tag, _)| [*tag]).collect();
        let instructions: Vec<_> = slots
            .iter()
            .zip(&data)
            .map(|((program_id, _, pool), tag)| BorrowedInstruction {
                program_id,
                data: tag,
                accounts: (0..=POOL_ACCOUNT_INDEX)
                    .map(|_| BorrowedAccountMeta {
                        pubkey: pool,
                        is_signer: false,
                        is_writable: false,
                    })
                    .collect(),
            })
            .collect();
        let mut bytes = construct_instructions_data(&instructions);
        store_current_index_checked(&mut bytes, current).unwrap();
        let mut lamports = 0;
        let sysvar = AccountInfo::new(&ID, false, false, &mut lamports, &mut bytes, &ID, false, 0);
        require_activation_batch(program, &sysvar, poll, confirmed)
    }

    #[test]
    fn network_costs_require_the_round_sponsor() {
        let sponsor = Pubkey::new_unique();
        let other = Pubkey::new_unique();
        let mut data = [0; SPONSORED_POLL_SPACE];
        data[POLL_SPACE..].copy_from_slice(sponsor.as_ref());
        assert_eq!(require_round_sponsor(&data, &sponsor), Ok(()));
        assert_eq!(require_round_sponsor(&data, &other), Err(LongshotError::InvalidAccount.into()));
        assert_eq!(require_round_sponsor(&data[..POLL_SPACE], &sponsor), Err(LongshotError::Configuration.into()));
    }

    #[test]
    fn first_three_require_exact_matching_suffix() {
        let program = Pubkey::new_unique();
        let poll = Pubkey::new_unique();
        let other_program = Pubkey::new_unique();
        let other_poll = Pubkey::new_unique();
        let fund = (&program, FUND_TAG, &poll);
        let ignored = (&other_program, FUND_TAG, &poll);
        let three = [fund, ignored, fund, ignored, fund];
        for (confirmed, current) in [(0, 0), (1, 2), (2, 4)] {
            assert_eq!(
                check_gate(&program, &poll, confirmed, current, &three),
                Ok(())
            );
        }
        let invalid = Err(LongshotError::ActivationRequiresThree.into());
        for wrong in [
            vec![fund],
            vec![fund, fund],
            vec![fund, fund, fund, fund],
            vec![fund, fund, (&program, FUND_TAG, &other_poll)],
            vec![fund, fund, ignored],
            vec![fund, fund, (&program, FUND_TAG + 1, &poll)],
        ] {
            assert_eq!(check_gate(&program, &poll, 0, 0, &wrong), invalid);
        }
        assert_eq!(check_gate(&program, &poll, 3, 0, &[fund]), Ok(()));
    }

    #[test]
    fn stake_challenge_binds_exact_commitment_envelope_and_nonce() {
        let program = Pubkey::new_unique();
        let vault = Pubkey::new_unique();
        let poll = Pubkey::new_unique();
        let seal = [13; 32];
        let digest = [14; 32];
        let initial = stake_challenge(&program, &vault, &poll, 10, &seal, &digest, 1, 100);
        assert_ne!(
            initial,
            stake_challenge(&program, &vault, &poll, 10, &[1; 32], &digest, 1, 100)
        );
        assert_ne!(
            initial,
            stake_challenge(&program, &vault, &poll, 10, &seal, &[1; 32], 1, 100)
        );
        assert_ne!(
            initial,
            stake_challenge(&program, &vault, &poll, 10, &seal, &digest, 2, 100)
        );
        assert_ne!(
            initial,
            stake_challenge(&program, &vault, &poll, 11, &seal, &digest, 1, 100)
        );
        assert_ne!(
            initial,
            stake_challenge(&program, &vault, &poll, 10, &seal, &digest, 1, 101)
        );
        assert_ne!(
            initial,
            stake_challenge(&program, &vault, &vault, 10, &seal, &digest, 1, 100)
        );
    }
}
