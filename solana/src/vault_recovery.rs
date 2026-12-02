use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::AccountInfo, clock::Clock, entrypoint::ProgramResult, hash::hashv,
    program_error::ProgramError, pubkey::Pubkey, sysvar::Sysvar,
};

use crate::{
    checked, create_pda,
    passkey::verify_passkey,
    require_key, save, signer,
    vault::{read_vault, withdraw_with_key},
    LongshotError, USDC_MINT,
};

const BACKUP_SEED: &[u8] = b"vault-backup";
const BACKUP_DOMAIN: &[u8] = b"longshot:v1:backup";
const BACKUP_KIND: u8 = 5;
const BACKUP_SPACE: usize = 66;
const REVOKED: [u8; 33] = [0; 33];

#[derive(BorshDeserialize, BorshSerialize)]
struct Backup {
    kind: u8,
    vault: [u8; 32],
    key: [u8; 33],
}

pub fn backup_address(program: &Pubkey, vault: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[BACKUP_SEED, vault.as_ref()], program)
}

pub fn backup_challenge(
    program: &Pubkey,
    vault: &Pubkey,
    key: &[u8; 33],
    nonce: u64,
    expires_at: i64,
) -> [u8; 32] {
    hashv(&[
        BACKUP_DOMAIN,
        program.as_ref(),
        USDC_MINT.as_ref(),
        vault.as_ref(),
        key,
        &nonce.to_le_bytes(),
        &expires_at.to_le_bytes(),
    ])
    .to_bytes()
}

fn read_backup(
    program: &Pubkey,
    vault: &Pubkey,
    account: &AccountInfo<'_>,
) -> Result<Backup, ProgramError> {
    require_key(account, &backup_address(program, vault).0)?;
    if account.owner != program || account.data_len() != BACKUP_SPACE {
        return Err(LongshotError::InvalidAccount.into());
    }
    let backup = Backup::try_from_slice(&account.try_borrow_data()?)
        .map_err(|_| LongshotError::InvalidAccount)?;
    if backup.kind != BACKUP_KIND || backup.vault != vault.to_bytes() {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(backup)
}

pub(crate) fn configure_backup(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    data: &[u8],
) -> ProgramResult {
    let [payer, vault_account, backup_account, system, instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if data.len() <= 49 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let key: [u8; 33] = data[..33].try_into().unwrap();
    let nonce = u64::from_le_bytes(data[33..41].try_into().unwrap());
    let expires_at = i64::from_le_bytes(data[41..49].try_into().unwrap());
    if key != REVOKED && !matches!(key[0], 2 | 3) {
        return Err(ProgramError::InvalidInstructionData);
    }
    if expires_at <= Clock::get()?.unix_timestamp {
        return Err(LongshotError::WithdrawalExpired.into());
    }
    signer(payer)?;
    let mut vault = read_vault(program, vault_account)?;
    if nonce != vault.nonce {
        return Err(LongshotError::VaultNonceMismatch.into());
    }
    if key == vault.key {
        return Err(ProgramError::InvalidInstructionData);
    }
    let (address, bump) = backup_address(program, vault_account.key);
    require_key(backup_account, &address)?;
    let challenge = backup_challenge(program, vault_account.key, &key, nonce, expires_at);
    verify_passkey(
        program,
        instructions,
        &vault.key,
        &vault.rp_id_hash,
        &vault.origin_hash,
        &challenge,
        &data[49..],
    )?;

    if backup_account.owner == program {
        read_backup(program, vault_account.key, backup_account)?;
    } else {
        if key == REVOKED {
            return Err(LongshotError::InvalidAccount.into());
        }
        create_pda(
            program,
            payer,
            backup_account,
            system,
            BACKUP_SPACE,
            &[BACKUP_SEED, vault_account.key.as_ref(), &[bump]],
        )?;
    }
    vault.nonce = checked(vault.nonce.checked_add(1))?;
    save(vault_account, &vault)?;
    save(
        backup_account,
        &Backup {
            kind: BACKUP_KIND,
            vault: vault_account.key.to_bytes(),
            key,
        },
    )
}

pub(crate) fn withdraw(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    data: &[u8],
) -> ProgramResult {
    let (backup_account, withdrawal_accounts) = accounts
        .split_last()
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    let vault = withdrawal_accounts
        .get(1)
        .ok_or(ProgramError::NotEnoughAccountKeys)?;
    let backup = read_backup(program, vault.key, backup_account)?;
    if backup.key == REVOKED {
        return Err(LongshotError::InvalidAccount.into());
    }
    withdraw_with_key(program, withdrawal_accounts, data, Some(&backup.key))
}
