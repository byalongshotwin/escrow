use borsh::{BorshDeserialize, BorshSerialize};
use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_program::{
    account_info::AccountInfo,
    clock::Clock,
    entrypoint::ProgramResult,
    hash::hashv,
    instruction::{get_stack_height, Instruction, TRANSACTION_LEVEL_STACK_HEIGHT},
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::Sysvar,
};

use crate::{
    create_pda, read_entry, read_poll, release::require_release, require_key, save, save_poll,
    signer, vault_payout::require_upgrade_authority, vault_round::MODE, LongshotError, ENTRY_SPACE,
};

const GUARDIAN_SEED: &[u8] = b"reveal-guardians";
const OPENING_DOMAIN: &[u8] = b"longshot:v1:guardian-opening";
const GUARDIAN_KIND: u8 = 6;
const GUARDIAN_SPACE: usize = 193;
const ED25519: Pubkey = solana_program::pubkey!("Ed25519SigVerify111111111111111111111111111");
const KEY_OFFSET: usize = 16;
const SIGNATURE_OFFSET: usize = 48;
const MESSAGE_OFFSET: usize = 112;
const PROOF_HEADER: [u8; KEY_OFFSET] = [
    1, 0, 48, 0, 255, 255, 16, 0, 255, 255, 112, 0, 32, 0, 255, 255,
];

#[derive(BorshDeserialize, BorshSerialize)]
pub(crate) struct Guardians {
    kind: u8,
    attestation_keys: [[u8; 32]; 3],
    encryption_keys: [[u8; 32]; 3],
}

pub fn guardian_address(program: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[GUARDIAN_SEED], program)
}

pub(crate) fn read_guardian_config(
    program: &Pubkey,
    account: &AccountInfo<'_>,
) -> Result<Guardians, ProgramError> {
    require_key(account, &guardian_address(program).0)?;
    if account.owner != program || account.data_len() != GUARDIAN_SPACE {
        return Err(LongshotError::InvalidAccount.into());
    }
    let config = Guardians::try_from_slice(&account.try_borrow_data()?)
        .map_err(|_| LongshotError::InvalidAccount)?;
    if config.kind != GUARDIAN_KIND {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(config)
}

pub(crate) fn initialize(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [payer, authority, config, deployed_program, program_data, system] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() != GUARDIAN_SPACE - 1 {
        return Err(ProgramError::InvalidInstructionData);
    }
    signer(payer)?;
    require_upgrade_authority(program, deployed_program, program_data, authority)?;

    let mut keys = [[0u8; 32]; 6];
    for (key, bytes) in keys.iter_mut().zip(args.chunks_exact(32)) {
        key.copy_from_slice(bytes);
    }
    if keys
        .iter()
        .enumerate()
        .any(|(index, key)| *key == [0; 32] || keys[..index].contains(key))
    {
        return Err(LongshotError::Configuration.into());
    }
    // Avoid aliases under the RFC 7748 operation that masks the top bit and
    // reduces a noncanonical coordinate modulo 2^255 - 19.
    const FIELD_PRIME: [u8; 32] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ];
    if keys[3..]
        .iter()
        .any(|key| key.iter().rev().cmp(FIELD_PRIME.iter().rev()).is_ge())
    {
        return Err(LongshotError::Configuration.into());
    }
    let (address, bump) = guardian_address(program);
    require_key(config, &address)?;
    create_pda(
        program,
        payer,
        config,
        system,
        GUARDIAN_SPACE,
        &[GUARDIAN_SEED, &[bump]],
    )?;
    save(
        config,
        &Guardians {
            kind: GUARDIAN_KIND,
            attestation_keys: keys[..3].try_into().unwrap(),
            encryption_keys: keys[3..].try_into().unwrap(),
        },
    )
}

pub fn opening_digest(
    program: &Pubkey,
    poll: &Pubkey,
    entrant: &Pubkey,
    envelope_digest: &[u8; 32],
    choice: u8,
    salt: &[u8; 32],
) -> [u8; 32] {
    hashv(&[
        OPENING_DOMAIN,
        program.as_ref(),
        poll.as_ref(),
        entrant.as_ref(),
        envelope_digest,
        &[choice],
        salt,
    ])
    .to_bytes()
}

// The runtime verifies the signature, while this parser binds the verified key
// and message to this opening. Offsets may only reference the proof itself.
pub(crate) fn verified_key(instruction: &Instruction, message: &[u8]) -> Result<[u8; 32], ProgramError> {
    let data = &instruction.data;
    let mut header = PROOF_HEADER;
    let length = u16::try_from(message.len()).map_err(|_| ProgramError::InvalidInstructionData)?;
    header[12..14].copy_from_slice(&length.to_le_bytes());
    if instruction.program_id != ED25519
        || !instruction.accounts.is_empty()
        || data.len() != MESSAGE_OFFSET + message.len()
        || data[..KEY_OFFSET] != header
        || data[MESSAGE_OFFSET..] != *message
    {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(data[KEY_OFFSET..SIGNATURE_OFFSET].try_into().unwrap())
}

fn verify_quorum(
    program: &Pubkey,
    instructions: &AccountInfo<'_>,
    guardians: &Guardians,
    digest: &[u8; 32],
) -> ProgramResult {
    if get_stack_height() > TRANSACTION_LEVEL_STACK_HEIGHT || instructions.data_len() < 2 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let index = usize::from(load_current_index_checked(instructions)?);
    let first = index
        .checked_sub(2)
        .ok_or(ProgramError::InvalidInstructionData)?;
    if load_instruction_at_checked(index, instructions)?.program_id != *program {
        return Err(ProgramError::InvalidInstructionData);
    }
    let a = verified_key(&load_instruction_at_checked(first, instructions)?, digest)?;
    let b = verified_key(
        &load_instruction_at_checked(first + 1, instructions)?,
        digest,
    )?;
    if a == b
        || !guardians.attestation_keys.contains(&a)
        || !guardians.attestation_keys.contains(&b)
    {
        return Err(ProgramError::InvalidInstructionData);
    }
    Ok(())
}

pub(crate) fn reveal(program: &Pubkey, accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [entrant, poll_account, entry_account, release, config, instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    if args.len() != 33 {
        return Err(ProgramError::InvalidInstructionData);
    }
    let mut poll = read_poll(program, poll_account)?;
    if poll.mode != MODE {
        return Err(LongshotError::Configuration.into());
    }
    require_release(program, poll_account.key, &poll, release)?;
    let guardians = read_guardian_config(program, config)?;
    let mut entry = read_entry(program, entry_account, poll_account.key, entrant.key, MODE)?;
    let envelope_digest = entry_account.try_borrow_data()?
        [ENTRY_SPACE..crate::vault_round::VAULT_ENTRY_PROTOTYPE_SPACE]
        .try_into()
        .map_err(|_| LongshotError::InvalidAccount)?;
    let choice = args[0];
    let salt = args[1..].try_into().unwrap();
    let digest = opening_digest(
        program,
        poll_account.key,
        entrant.key,
        &envelope_digest,
        choice,
        salt,
    );
    verify_quorum(program, instructions, &guardians, &digest)?;

    #[cfg(feature = "verifiable-wallet-seal")]
    poll.reveal_attested_seal(Clock::get()?.unix_timestamp, &mut entry, choice, &envelope_digest)?;
    #[cfg(not(feature = "verifiable-wallet-seal"))]
    poll.reveal(
        Clock::get()?.unix_timestamp,
        poll_account.key,
        &mut entry,
        choice,
        salt,
    )?;
    save_poll(poll_account, &poll)?;
    save(entry_account, &entry)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proof_requires_the_single_self_contained_verified_message() {
        let digest = [11u8; 32];
        let mut data = vec![0; MESSAGE_OFFSET + digest.len()];
        data[..KEY_OFFSET].copy_from_slice(&PROOF_HEADER);
        data[KEY_OFFSET..SIGNATURE_OFFSET].fill(8);
        data[MESSAGE_OFFSET..].copy_from_slice(&digest);
        let mut instruction = Instruction {
            program_id: ED25519,
            accounts: vec![],
            data,
        };
        assert_eq!(verified_key(&instruction, &digest), Ok([8; 32]));
        assert!(verified_key(&instruction, &[10; 32]).is_err());
        instruction.data[14..16].copy_from_slice(&0u16.to_le_bytes());
        assert!(verified_key(&instruction, &digest).is_err());
    }
}
