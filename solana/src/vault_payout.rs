use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo, entrypoint::ProgramResult, program_error::ProgramError,
    pubkey::Pubkey,
};
#[cfg(feature = "direct-treasury")]
use solana_system_interface::program as system_program;
#[cfg(feature = "direct-treasury")]
use spl_token::state::AccountState;

#[cfg(not(feature = "direct-treasury"))]
use crate::vault::read_vault;
use crate::{
    create_pda, expected_ata, read_entry, read_poll, require_ata, require_key, require_mint, save,
    series, signer, transfer, vault_round::MODE, LongshotError,
    POLL_CLAIM_COUNT_OFFSET, POLL_SPACE,
};

const FEE_CONFIG_SEED: &[u8] = b"fee-config";
const FEE_CONFIG_KIND: u8 = 4;
const FEE_CONFIG_SPACE: usize = 33;
#[cfg(feature = "direct-treasury")]
const PAYOUT_SEED: &[u8] = b"payout";
const UPGRADEABLE_LOADER: Pubkey =
    solana_program::pubkey!("BPFLoaderUpgradeab1e11111111111111111111111");

#[derive(BorshDeserialize, BorshSerialize)]
pub(crate) struct FeeConfig {
    kind: u8,
    pub(crate) treasury: [u8; 32],
}

#[cfg(feature = "direct-treasury")]
fn is_wallet_key(key: &Pubkey) -> bool {
    if key == &system_program::ID {
        return false;
    }

    #[cfg(target_os = "solana")]
    let on_curve = {
        // The pinned SDK only implements Pubkey::is_on_curve on hosts.
        const CURVE25519_EDWARDS: u64 = 0;
        // SAFETY: The key supplies all 32 input bytes. Validation has no output bytes.
        unsafe {
            solana_define_syscall::definitions::sol_curve_validate_point(
                CURVE25519_EDWARDS,
                key.as_array().as_ptr(),
                core::ptr::null_mut(),
            ) == 0
        }
    };

    #[cfg(not(target_os = "solana"))]
    let on_curve = key.is_on_curve();
    on_curve
}

pub(crate) fn read_fee_config(
    program: &Pubkey,
    account: &AccountInfo<'_>,
) -> Result<FeeConfig, ProgramError> {
    let (address, _) = Pubkey::find_program_address(&[FEE_CONFIG_SEED], program);
    require_key(account, &address)?;
    if account.owner != program || account.data_len() != FEE_CONFIG_SPACE {
        return Err(LongshotError::InvalidAccount.into());
    }
    let config = FeeConfig::try_from_slice(&account.try_borrow_data()?)
        .map_err(|_| LongshotError::InvalidAccount)?;
    if config.kind != FEE_CONFIG_KIND {
        return Err(LongshotError::InvalidAccount.into());
    }
    // Legacy FeeConfig accounts pin an off-curve passkey vault PDA.
    #[cfg(feature = "direct-treasury")]
    if !is_wallet_key(&Pubkey::new_from_array(config.treasury)) {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(config)
}

pub(crate) fn require_upgrade_authority(
    program: &Pubkey,
    deployed_program: &AccountInfo<'_>,
    program_data: &AccountInfo<'_>,
    authority: &AccountInfo<'_>,
) -> ProgramResult {
    require_key(deployed_program, program)?;
    let (address, _) = Pubkey::find_program_address(&[program.as_ref()], &UPGRADEABLE_LOADER);
    require_key(program_data, &address)?;
    if deployed_program.owner != &UPGRADEABLE_LOADER
        || !deployed_program.executable
        || program_data.owner != &UPGRADEABLE_LOADER
        || program_data.executable
    {
        return Err(LongshotError::InvalidAccount.into());
    }

    // Upgradeable loader V3 uses bincode: Program = u32 tag + address; ProgramData
    // = u32 tag + deployment slot + Option<authority> metadata, followed by the ELF.
    let program_header = deployed_program.try_borrow_data()?;
    if program_header.len() != 36
        || program_header[..4] != 2u32.to_le_bytes()
        || program_header[4..] != program_data.key.to_bytes()
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    let data_header = program_data.try_borrow_data()?;
    if data_header.len() < 45
        || data_header[..4] != 3u32.to_le_bytes()
        || data_header[12] != 1
        || data_header[13..45] != authority.key.to_bytes()
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    signer(authority)
}

pub(crate) fn initialize_fees(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    #[cfg(feature = "direct-treasury")]
    let (treasury_ata, accounts) = accounts
        .split_last()
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    let [payer, authority, config, treasury, deployed_program, program_data, system] = accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    signer(payer)?;
    require_upgrade_authority(program, deployed_program, program_data, authority)?;
    #[cfg(feature = "direct-treasury")]
    {
        if treasury.executable
            || treasury.owner != &system_program::ID
            || !treasury.data_is_empty()
            || !is_wallet_key(treasury.key)
        {
            return Err(LongshotError::InvalidAccount.into());
        }
        require_ata(treasury_ata, treasury.key)?;
    }
    #[cfg(not(feature = "direct-treasury"))]
    read_vault(program, treasury)?;
    let (address, bump) = Pubkey::find_program_address(&[FEE_CONFIG_SEED], program);
    require_key(config, &address)?;
    create_pda(
        program,
        payer,
        config,
        system,
        FEE_CONFIG_SPACE,
        &[FEE_CONFIG_SEED, &[bump]],
    )?;
    save(
        config,
        &FeeConfig {
            kind: FEE_CONFIG_KIND,
            treasury: treasury.key.to_bytes(),
        },
    )
}

fn split_payout(gross: u64, stake: u64) -> (u64, u64, u64) {
    let profit = gross.saturating_sub(stake);
    let platform = profit / 100;
    let creator = profit / 400;
    (gross - platform - creator, platform, creator)
}

#[cfg(feature = "direct-treasury")]
fn available_usdc(account: &AccountInfo<'_>, owner: &Pubkey) -> Result<u64, ProgramError> {
    let token = crate::owned_usdc_account(account, owner)?;
    if account.executable || token.state != AccountState::Initialized {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(token.amount)
}

#[cfg(feature = "direct-treasury")]
pub(crate) fn require_destinations(
    program: &Pubkey,
    recipients: &[(&AccountInfo<'_>, &Pubkey, u64)],
    canonical_proofs: &[AccountInfo<'_>],
) -> ProgramResult {
    if canonical_proofs.len() > recipients.len() {
        return Err(LongshotError::InvalidAccount.into());
    }
    let mut used = 0u8;
    for &(account, beneficiary, amount) in recipients {
        let canonical = expected_ata(beneficiary);
        let owner = if account.key == &canonical {
            *beneficiary
        } else {
            let (authority, _) = Pubkey::find_program_address(&[PAYOUT_SEED, beneficiary.as_ref()], program);
            require_key(account, &expected_ata(&authority))?;
            // A shared beneficiary may use one canonical proof for several payout roles.
            let index = canonical_proofs.iter().position(|proof| proof.key == &canonical)
                .ok_or(LongshotError::InvalidAccount)?;
            used |= 1 << index;
            if amount > 0 {
                let proof = &canonical_proofs[index];
                // A missing ATA can be created idempotently, even if its address holds SOL.
                if proof.owner == &system_program::ID && proof.try_borrow_data()?.is_empty() {
                    return Err(LongshotError::InvalidAccount.into());
                }
                match available_usdc(proof, beneficiary) {
                    Ok(_) => return Err(LongshotError::InvalidAccount.into()),
                    Err(ProgramError::AccountBorrowFailed) => return Err(ProgramError::AccountBorrowFailed),
                    Err(_) => {}
                }
            }
            authority
        };
        if amount > 0 {
            available_usdc(account, &owner)?;
        }
    }
    if used.count_ones() as usize != canonical_proofs.len() {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(())
}

#[cfg(feature = "direct-treasury")]
pub(crate) fn sweep(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    let [beneficiary, authority, source, destination, mint, token] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    require_mint(mint, token)?;
    let (expected, bump) = Pubkey::find_program_address(&[PAYOUT_SEED, beneficiary.key.as_ref()], program);
    require_key(authority, &expected)?;
    require_key(source, &expected_ata(&expected))?;
    let amount = available_usdc(source, &expected)?;
    if destination.key != &expected_ata(beneficiary.key) {
        signer(beneficiary)?;
    }
    available_usdc(destination, beneficiary.key)?;
    if amount == 0 {
        return Ok(());
    }
    transfer(source, mint, destination, authority, token, amount,
        Some(&[PAYOUT_SEED, beneficiary.key.as_ref(), &[bump]]))
}

pub(crate) fn claimed_count(account: &AccountInfo<'_>) -> Result<u64, ProgramError> {
    let data = account.try_borrow_data()?;
    let count = data
        .get(POLL_CLAIM_COUNT_OFFSET..POLL_SPACE)
        .ok_or(LongshotError::InvalidAccount)?;
    Ok(u64::from_le_bytes(count.try_into().unwrap()))
}

pub(crate) fn claim(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    let [poll_account, participant, entry_account, participant_ata, source, config, creator, creator_ata, treasury, treasury_ata, mint, token, canonical_proofs @ ..] =
        accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let poll = read_poll(program, poll_account)?;
    if poll.mode != MODE {
        return Err(LongshotError::Configuration.into());
    }
    if !poll_account.is_writable {
        return Err(LongshotError::InvalidAccount.into());
    }
    let config = read_fee_config(program, config)?;
    require_key(creator, &Pubkey::new_from_array(poll.creator))?;
    require_key(treasury, &Pubkey::new_from_array(config.treasury))?;
    #[cfg(not(feature = "direct-treasury"))]
    {
        if !canonical_proofs.is_empty() {
            return Err(ProgramError::NotEnoughAccountKeys);
        }
        read_vault(program, treasury)?;
        require_ata(treasury_ata, treasury.key)?;
        require_key(creator_ata, &expected_ata(creator.key))?;
    }
    require_mint(mint, token)?;
    require_ata(source, poll_account.key)?;
    let mut entry = read_entry(
        program,
        entry_account,
        poll_account.key,
        participant.key,
        poll.mode,
    )?;
    if entry.claimed {
        return Err(LongshotError::AlreadyClaimed.into());
    }
    let funded_offset = if poll.network_cost_enabled() {
        let data = entry_account.try_borrow_data()?;
        let offset = data
            .get(crate::vault_round::VAULT_ENTRY_SPACE..crate::vault_round::NETWORK_ENTRY_SPACE)
            .ok_or(LongshotError::InvalidAccount)?;
        u64::from_le_bytes(offset.try_into().unwrap())
    } else {
        0
    };
    let gross = poll.payout_with_offset(&entry, funded_offset)?;
    let (net, platform, creator_fee) = split_payout(gross, entry.amount);
    #[cfg(feature = "direct-treasury")]
    require_destinations(program, &[
        (participant_ata, participant.key, net),
        (treasury_ata, treasury.key, platform),
        (creator_ata, creator.key, creator_fee),
    ], canonical_proofs)?;
    #[cfg(not(feature = "direct-treasury"))]
    {
        if net > 0 {
            require_ata(participant_ata, participant.key)?;
        } else {
            // The entry binds the participant. A zero claim has no token transfer.
            require_key(participant_ata, &expected_ata(participant.key))?;
        }
        if creator_fee > 0 {
            require_ata(creator_ata, creator.key)?;
        }
    }
    let next_count = claimed_count(poll_account)?
        .checked_add(1)
        .filter(|count| *count <= poll.entry_count)
        .ok_or(LongshotError::InvalidAccount)?;

    // Failures roll back both claim records and every transfer.
    entry.claimed = true;
    save(entry_account, &entry)?;
    poll_account.try_borrow_mut_data()?[POLL_CLAIM_COUNT_OFFSET..POLL_SPACE]
        .copy_from_slice(&next_count.to_le_bytes());
    let nonce = poll.nonce.to_le_bytes();
    let bump = [poll.bump];
    let round = series::RoundMeta::decode(&poll_account.try_borrow_data()?);
    let seeds = match &round {
        Some(round) => [series::ROUND_SEED, round.series.as_ref(), &nonce, &bump],
        None => [b"poll".as_slice(), &poll.creator, &nonce, &bump],
    };
    for (recipient, amount) in [
        (participant_ata, net),
        (treasury_ata, platform),
        (creator_ata, creator_fee),
    ] {
        if amount > 0 {
            transfer(
                source,
                mint,
                recipient,
                poll_account,
                token,
                amount,
                Some(&seeds),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::split_payout;

    #[test]
    fn fees_floor_independently_on_positive_profit() {
        assert_eq!(split_payout(800, 900), (800, 0, 0));
        assert_eq!(split_payout(900, 900), (900, 0, 0));
        assert_eq!(split_payout(999, 900), (999, 0, 0));
        assert_eq!(split_payout(1299, 900), (1296, 3, 0));
        assert_eq!(split_payout(1300, 900), (1295, 4, 1));
        let (net, platform, creator) = split_payout(u64::MAX, 1);
        assert_eq!(net + platform + creator, u64::MAX);
    }
}

#[cfg(all(test, feature = "direct-treasury"))]
mod destination_tests {
    use super::*;
    use crate::USDC_MINT;
    use solana_program::program_pack::Pack;
    use spl_token::state::{Account as TokenAccount, Mint};

    struct TestAccount {
        key: Pubkey,
        owner: Pubkey,
        data: Vec<u8>,
        lamports: u64,
    }

    impl TestAccount {
        fn new(key: Pubkey, owner: Pubkey, data: Vec<u8>) -> Self {
            Self { key, owner, data, lamports: 1 }
        }

        fn usdc(key: Pubkey, owner: Pubkey, state: AccountState) -> Self {
            let mut data = vec![0; TokenAccount::LEN];
            TokenAccount::pack(TokenAccount { mint: USDC_MINT, owner, state, ..TokenAccount::default() }, &mut data).unwrap();
            Self::new(key, spl_token::ID, data)
        }

        fn info(&mut self, signer: bool) -> AccountInfo<'_> {
            AccountInfo::new(&self.key, signer, true, &mut self.lamports, &mut self.data, &self.owner, false, 0)
        }
    }

    #[test]
    fn payout_destinations_bind_wallet_and_recovery_authority() {
        let program = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let (authority, _) = Pubkey::find_program_address(&[PAYOUT_SEED, wallet.as_ref()], &program);
        for owner in [wallet, authority] {
            let mut account = TestAccount::usdc(expected_ata(&owner), owner, AccountState::Initialized);
            let mut blocked = TestAccount::usdc(expected_ata(&wallet), wallet, AccountState::Frozen);
            let proofs = [blocked.info(false)];
            let evidence = if owner == wallet { &proofs[..0] } else { &proofs[..] };
            assert_eq!(require_destinations(&program, &[(&account.info(false), &wallet, 1)], evidence), Ok(()));
            assert!(require_destinations(&program, &[(&account.info(false), &Pubkey::new_unique(), 0)], &[]).is_err());
            let mut frozen = TestAccount::usdc(account.key, owner, AccountState::Frozen);
            assert!(require_destinations(&program, &[(&frozen.info(false), &wallet, 1)], evidence).is_err());
            let mut reassigned = TestAccount::usdc(account.key, Pubkey::new_unique(), AccountState::Initialized);
            assert!(require_destinations(&program, &[(&reassigned.info(false), &wallet, 1)], evidence).is_err());
            let mut absent = TestAccount::new(account.key, system_program::ID, vec![]);
            assert_eq!(require_destinations(&program, &[(&absent.info(false), &wallet, 0)], evidence), Ok(()));
        }
    }

    #[test]
    fn healthy_or_repairable_wallet_accounts_receive_funds_directly() {
        let program = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let canonical = expected_ata(&wallet);
        let (authority, _) = Pubkey::find_program_address(&[PAYOUT_SEED, wallet.as_ref()], &program);
        let mut reserve = TestAccount::usdc(expected_ata(&authority), authority, AccountState::Initialized);
        let recipient = reserve.info(false);
        let amounts = [(&recipient, &wallet, 1), (&recipient, &wallet, 2)];
        assert!(require_destinations(&program, &amounts, &[]).is_err());
        let mut usable = TestAccount::usdc(canonical, wallet, AccountState::Initialized);
        assert_eq!(require_destinations(&program, &[(&recipient, &wallet, 0)], &[usable.info(false)]), Ok(()));
        for mut canonical_account in [
            TestAccount::new(canonical, system_program::ID, vec![]),
            TestAccount::usdc(canonical, wallet, AccountState::Initialized),
            TestAccount::usdc(Pubkey::new_unique(), wallet, AccountState::Frozen),
        ] {
            assert!(require_destinations(&program, &amounts, &[canonical_account.info(false)]).is_err());
        }
        let mut occupied = TestAccount::usdc(canonical, Pubkey::new_unique(), AccountState::Initialized);
        assert_eq!(require_destinations(&program, &amounts, &[occupied.info(false)]), Ok(()));
    }

    #[test]
    fn sweeping_an_empty_balance_preserves_destination_authorization() {
        let program = Pubkey::new_unique();
        let wallet = Pubkey::new_unique();
        let (pda, _) = Pubkey::find_program_address(&[PAYOUT_SEED, wallet.as_ref()], &program);
        let mut beneficiary = TestAccount::new(wallet, system_program::ID, vec![]);
        let mut authority = TestAccount::new(pda, system_program::ID, vec![]);
        let mut source = TestAccount::usdc(expected_ata(&pda), pda, AccountState::Initialized);
        let mut mint_bytes = vec![0; Mint::LEN];
        Mint::pack(Mint { decimals: 6, is_initialized: true, ..Mint::default() }, &mut mint_bytes).unwrap();
        let mut mint = TestAccount::new(USDC_MINT, spl_token::ID, mint_bytes);
        let mut token = TestAccount::new(spl_token::ID, Pubkey::new_unique(), vec![]);
        let mut check = |receiver: &mut TestAccount, signed| sweep(&program, &[
            beneficiary.info(signed), authority.info(false), source.info(false), receiver.info(false),
            mint.info(false), token.info(false),
        ]);
        let mut canonical = TestAccount::usdc(expected_ata(&wallet), wallet, AccountState::Initialized);
        assert_eq!(check(&mut canonical, false), Ok(()));
        let mut other_account = TestAccount::usdc(Pubkey::new_unique(), wallet, AccountState::Initialized);
        assert_eq!(check(&mut other_account, false), Err(ProgramError::MissingRequiredSignature));
        assert_eq!(check(&mut other_account, true), Ok(()));
        let mut other_owner = TestAccount::usdc(Pubkey::new_unique(), Pubkey::new_unique(), AccountState::Initialized);
        assert!(check(&mut other_owner, true).is_err());
    }
}
