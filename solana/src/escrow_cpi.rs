use solana_program::{
    instruction::{AccountMeta, Instruction},
    program_error::ProgramError,
    pubkey::Pubkey,
};
use solana_system_interface::program as system_program;

// The System Program uses fixed-width, little-endian bincode for these variants.
pub(super) fn create_account(
    payer: &Pubkey,
    account: &Pubkey,
    lamports: u64,
    space: u64,
    owner: &Pubkey,
) -> Instruction {
    let mut data = [0; 52];
    // CreateAccount has discriminator 0.
    data[4..12].copy_from_slice(&lamports.to_le_bytes());
    data[12..20].copy_from_slice(&space.to_le_bytes());
    data[20..].copy_from_slice(owner.as_ref());
    Instruction::new_with_bytes(
        system_program::ID,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*account, true),
        ],
    )
}

pub(super) fn transfer(payer: &Pubkey, account: &Pubkey, lamports: u64) -> Instruction {
    let mut data = [0; 12];
    data[0] = 2; // Transfer
    data[4..].copy_from_slice(&lamports.to_le_bytes());
    Instruction::new_with_bytes(
        system_program::ID,
        &data,
        vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*account, false),
        ],
    )
}

pub(super) fn allocate(account: &Pubkey, space: u64) -> Instruction {
    let mut data = [0; 12];
    data[0] = 8; // Allocate
    data[4..].copy_from_slice(&space.to_le_bytes());
    Instruction::new_with_bytes(
        system_program::ID,
        &data,
        vec![AccountMeta::new(*account, true)],
    )
}

pub(super) fn assign(account: &Pubkey, owner: &Pubkey) -> Instruction {
    let mut data = [0; 36];
    data[0] = 1; // Assign
    data[4..].copy_from_slice(owner.as_ref());
    Instruction::new_with_bytes(
        system_program::ID,
        &data,
        vec![AccountMeta::new(*account, true)],
    )
}

// The escrow uses a single token authority, so these instructions have no multisig accounts.
pub(super) fn transfer_checked(
    token_program: &Pubkey,
    source: &Pubkey,
    mint: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
    amount: u64,
    decimals: u8,
) -> Result<Instruction, ProgramError> {
    spl_token::check_program_account(token_program)?;
    let mut data = [0; 10];
    data[0] = 12; // TransferChecked
    data[1..9].copy_from_slice(&amount.to_le_bytes());
    data[9] = decimals;
    Ok(Instruction::new_with_bytes(
        *token_program,
        &data,
        vec![
            AccountMeta::new(*source, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
    ))
}

pub(super) fn close_account(
    token_program: &Pubkey,
    account: &Pubkey,
    destination: &Pubkey,
    authority: &Pubkey,
) -> Result<Instruction, ProgramError> {
    spl_token::check_program_account(token_program)?;
    Ok(Instruction::new_with_bytes(
        *token_program,
        &[9], // CloseAccount
        vec![
            AccountMeta::new(*account, false),
            AccountMeta::new(*destination, false),
            AccountMeta::new_readonly(*authority, true),
        ],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_system_interface::instruction as official_system;
    use spl_token::instruction as official_token;

    #[test]
    fn system_instructions_match_sdk() {
        let payer = Pubkey::new_unique();
        let account = Pubkey::new_unique();
        let owner = Pubkey::new_unique();
        let lamports = 0x1234_5678_9abc_def0;
        let space = 0xfedc_ba98_7654_3210;
        assert_eq!(
            create_account(&payer, &account, lamports, space, &owner),
            official_system::create_account(&payer, &account, lamports, space, &owner),
        );
        assert_eq!(
            transfer(&payer, &account, lamports),
            official_system::transfer(&payer, &account, lamports),
        );
        assert_eq!(
            allocate(&account, space),
            official_system::allocate(&account, space)
        );
        assert_eq!(
            assign(&account, &owner),
            official_system::assign(&account, &owner)
        );
    }

    #[test]
    fn token_instructions_match_sdk() {
        let source = Pubkey::new_unique();
        let mint = Pubkey::new_unique();
        let destination = Pubkey::new_unique();
        let authority = Pubkey::new_unique();
        let amount = 0x1234_5678_9abc_def0;
        for token in [spl_token::ID, Pubkey::new_unique()] {
            assert_eq!(
                transfer_checked(&token, &source, &mint, &destination, &authority, amount, 6),
                official_token::transfer_checked(
                    &token,
                    &source,
                    &mint,
                    &destination,
                    &authority,
                    &[],
                    amount,
                    6,
                ),
            );
            assert_eq!(
                close_account(&token, &source, &destination, &authority),
                official_token::close_account(&token, &source, &destination, &authority, &[]),
            );
        }
    }
}
