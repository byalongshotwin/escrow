use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint::ProgramResult, hash::hashv,
    program::invoke, program_error::ProgramError, pubkey::Pubkey, sysvar::Sysvar,
};
use solana_system_interface::program as system_program;
use spl_associated_token_account_interface::{
    instruction as ata_instruction, program as ata_program,
};

use crate::{
    checked, create_pda, expected_ata, passkey::verify_passkey, require_ata, require_key,
    require_mint, save, signer, transfer, LongshotError, USDC_MINT,
};

pub const VAULT_SPACE: usize = 107;
const VAULT_KIND: u8 = 3;
const VAULT_SEED: &[u8] = b"vault";
const WITHDRAW_DOMAIN: &[u8] = b"longshot:v1:withdraw";

#[derive(BorshDeserialize, BorshSerialize, Debug, PartialEq, Eq)]
pub struct Vault {
    pub kind: u8,
    pub bump: u8,
    pub key: [u8; 33],
    pub rp_id_hash: [u8; 32],
    pub origin_hash: [u8; 32],
    pub nonce: u64,
}

fn identity_seed(key: &[u8; 33], rp_id_hash: &[u8; 32], origin_hash: &[u8; 32]) -> [u8; 32] {
    hashv(&[key, rp_id_hash, origin_hash]).to_bytes()
}

pub fn vault_address(
    program: &Pubkey,
    key: &[u8; 33],
    rp_id_hash: &[u8; 32],
    origin_hash: &[u8; 32],
) -> (Pubkey, u8) {
    let seed = identity_seed(key, rp_id_hash, origin_hash);
    Pubkey::find_program_address(&[VAULT_SEED, &seed], program)
}

pub fn withdrawal_challenge(
    program: &Pubkey,
    vault: &Pubkey,
    destination: &Pubkey,
    amount: u64,
    nonce: u64,
    expires_at: i64,
) -> [u8; 32] {
    hashv(&[
        WITHDRAW_DOMAIN,
        program.as_ref(),
        USDC_MINT.as_ref(),
        vault.as_ref(),
        destination.as_ref(),
        &amount.to_le_bytes(),
        &nonce.to_le_bytes(),
        &expires_at.to_le_bytes(),
    ])
    .to_bytes()
}

pub(crate) fn read_vault(
    program: &Pubkey,
    account: &AccountInfo<'_>,
) -> Result<Vault, ProgramError> {
    if account.owner != program || account.data_len() != VAULT_SPACE {
        return Err(LongshotError::InvalidAccount.into());
    }
    let vault = Vault::try_from_slice(&account.try_borrow_data()?)
        .map_err(|_| LongshotError::InvalidAccount)?;
    let seed = identity_seed(&vault.key, &vault.rp_id_hash, &vault.origin_hash);
    let expected = Pubkey::create_program_address(&[VAULT_SEED, &seed, &[vault.bump]], program)
        .map_err(|_| LongshotError::InvalidAccount)?;
    if vault.kind != VAULT_KIND || account.key != &expected {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(vault)
}

pub(crate) fn transfer_from_vault<'a>(
    vault: &Vault,
    source: &AccountInfo<'a>,
    mint: &AccountInfo<'a>,
    destination: &AccountInfo<'a>,
    account: &AccountInfo<'a>,
    token: &AccountInfo<'a>,
    amount: u64,
) -> ProgramResult {
    let seed = identity_seed(&vault.key, &vault.rp_id_hash, &vault.origin_hash);
    transfer(
        source,
        mint,
        destination,
        account,
        token,
        amount,
        Some(&[VAULT_SEED, &seed, &[vault.bump]]),
    )
}

fn ensure_ata<'a>(
    payer: &AccountInfo<'a>,
    owner: &AccountInfo<'a>,
    account: &AccountInfo<'a>,
    mint: &AccountInfo<'a>,
    token: &AccountInfo<'a>,
    associated_token: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
) -> ProgramResult {
    require_key(associated_token, &ata_program::ID)?;
    require_key(system, &system_program::ID)?;
    require_key(account, &expected_ata(owner.key))?;
    let instruction = ata_instruction::create_associated_token_account_idempotent(
        payer.key, owner.key, mint.key, token.key,
    );
    invoke(
        &instruction,
        &[
            payer.clone(),
            account.clone(),
            owner.clone(),
            mint.clone(),
            system.clone(),
            token.clone(),
            associated_token.clone(),
        ],
    )?;
    require_ata(account, owner.key)
}

pub(crate) fn create(program: &Pubkey, accounts: &[AccountInfo<'_>], data: &[u8]) -> ProgramResult {
    let [payer, account, token_account, mint, token, associated_token, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() != 97 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let key: [u8; 33] = data[..33].try_into().unwrap();
    let rp_id_hash = data[33..65].try_into().unwrap();
    let origin_hash = data[65..].try_into().unwrap();
    if !matches!(key[0], 2 | 3) {
        return Err(ProgramError::InvalidInstructionData);
    }
    signer(payer)?;
    require_mint(mint, token)?;
    let seed = identity_seed(&key, &rp_id_hash, &origin_hash);
    let (expected, bump) = Pubkey::find_program_address(&[VAULT_SEED, &seed], program);
    require_key(account, &expected)?;
    if account.owner == program {
        let vault = read_vault(program, account)?;
        if vault.key != key || vault.rp_id_hash != rp_id_hash || vault.origin_hash != origin_hash {
            return Err(LongshotError::InvalidAccount.into());
        }
    } else {
        create_pda(
            program,
            payer,
            account,
            system,
            VAULT_SPACE,
            &[VAULT_SEED, &seed, &[bump]],
        )?;
        save(
            account,
            &Vault {
                kind: VAULT_KIND,
                bump,
                key,
                rp_id_hash,
                origin_hash,
                nonce: 0,
            },
        )?;
    }
    ensure_ata(
        payer,
        account,
        token_account,
        mint,
        token,
        associated_token,
        system,
    )
}

pub(crate) fn withdraw(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    data: &[u8],
) -> ProgramResult {
    withdraw_with_key(program, accounts, data, None)
}

pub(crate) fn withdraw_with_key(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    data: &[u8],
    enrolled_backup_key: Option<&[u8; 33]>,
) -> ProgramResult {
    let [payer, account, source, destination, destination_ata, mint, token, associated_token, system, instructions] =
        accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() <= 24 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let amount = u64::from_le_bytes(data[..8].try_into().unwrap());
    let nonce = u64::from_le_bytes(data[8..16].try_into().unwrap());
    let expires_at = i64::from_le_bytes(data[16..24].try_into().unwrap());
    if amount == 0 {
        return Err(LongshotError::InvalidAmount.into());
    }
    if expires_at <= Clock::get()?.unix_timestamp {
        return Err(LongshotError::WithdrawalExpired.into());
    }
    signer(payer)?;
    require_mint(mint, token)?;
    let mut vault = read_vault(program, account)?;
    if nonce != vault.nonce {
        return Err(LongshotError::VaultNonceMismatch.into());
    }
    require_ata(source, account.key)?;
    if source.key == destination_ata.key
        || destination.executable
        || destination.owner == &spl_token::ID
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    require_key(destination_ata, &expected_ata(destination.key))?;
    let challenge = withdrawal_challenge(
        program,
        account.key,
        destination.key,
        amount,
        nonce,
        expires_at,
    );
    verify_passkey(
        program,
        instructions,
        enrolled_backup_key.unwrap_or(&vault.key),
        &vault.rp_id_hash,
        &vault.origin_hash,
        &challenge,
        &data[24..],
    )?;

    // The nonce rolls back with the transfer if the transaction fails.
    vault.nonce = checked(vault.nonce.checked_add(1))?;
    save(account, &vault)?;
    ensure_ata(
        payer,
        destination,
        destination_ata,
        mint,
        token,
        associated_token,
        system,
    )?;
    transfer_from_vault(
        &vault,
        source,
        mint,
        destination_ata,
        account,
        token,
        amount,
    )
}
