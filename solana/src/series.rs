use borsh::{BorshDeserialize, BorshSerialize};
use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_program::{
    account_info::AccountInfo,
    clock::Clock,
    entrypoint::ProgramResult,
    hash::{hash, hashv},
    instruction::{get_stack_height, TRANSACTION_LEVEL_STACK_HEIGHT},
    program_error::ProgramError,
    pubkey::Pubkey,
    sysvar::Sysvar,
};

#[cfg(not(feature = "direct-treasury"))]
use crate::vault_round::FUND_TAG;
use crate::{
    check_pool_text, checked, create_pda, create_round_escrow, expected_ata,
    guardian::verified_key,
    passkey::verify_passkey,
    read_entry, read_poll, require_ata, require_key, require_mint, save, save_poll, signer, system_program, transfer,
    validate_pool_text,
    vault::read_vault,
    vault_payout::read_fee_config,
    vault_round::{MODE, WALLET_FUND_TAG},
    LongshotError, Poll, MAX_ENTRY, MAX_POOL_QUESTION_BYTES, OPEN, POLL_CLAIM_COUNT_OFFSET,
    POLL_KIND, POLL_SPACE, REVEAL_SECONDS, USDC_MINT,
};

pub const SERIES_SEED: &[u8] = b"series";
pub const WALLET_CREATE_TAG: u8 = 26;
pub const DEFERRED_CREATE_TAG: u8 = 27;
pub const SETUP_PAYMENT_TAG: u8 = 28;
pub const DEFERRED_COST_CREATE_TAG: u8 = 29;
const MAX_SETUP_SHARE: u64 = 500_000;
pub const SERIES_SPACE: usize = 640;
const SERIES_FOOTER: usize = 8;
pub const CLOSED_FLOOR_OFFSET: usize = SERIES_SPACE - SERIES_FOOTER;
pub const ROUND_SEED: &[u8] = b"series-round";
pub const ROUND_META_OFFSET: usize = 704;
pub const SPONSORED_POLL_SPACE: usize = POLL_SPACE + 32;
const SERIES_DOMAIN: &[u8] = b"longshot:v1:series";
const SERIES_KIND: u8 = 7;
const SERIES_HEADER: usize = 35;
const CONFIG_HEADER: usize = 37;
const MIN_ENTRY: u64 = 1_000_000;
#[cfg(not(feature = "direct-treasury"))]
const P256: Pubkey = solana_program::pubkey!("Secp256r1SigVerify1111111111111111111111111");
const PUBLICATION_PROMPT: &[u8] = b"Publish this pool on By a Longshot.\n";
const POOL_LABEL: &[u8] = b"\nPool: ";
const PROGRAM_LABEL: &[u8] = b"\nProgram: ";
const MAX_PUBKEY_BASE58_LEN: usize = 44;
const MAX_PUBLICATION_MESSAGE_LEN: usize = PUBLICATION_PROMPT.len()
    + MAX_POOL_QUESTION_BYTES
    + POOL_LABEL.len()
    + PROGRAM_LABEL.len()
    + 2 * MAX_PUBKEY_BASE58_LEN;

#[derive(BorshDeserialize, BorshSerialize, Debug, PartialEq, Eq)]
pub struct SeriesConfig {
    pub anchor: i64,
    pub duration: u32,
    pub rule: u8,
    pub entry_amount: u64,
    pub minimum: u64,
    pub maximum: u64,
    #[cfg_attr(feature = "direct-treasury", borsh(deserialize_with = "crate::escrow_codec::read_text"))]
    pub question: String,
    #[cfg_attr(feature = "direct-treasury", borsh(deserialize_with = "crate::escrow_codec::read_texts"))]
    pub options: Vec<String>,
}

impl SeriesConfig {
    fn decode(data: &[u8]) -> Result<Self, ProgramError> {
        check_pool_text(
            data.get(CONFIG_HEADER..)
                .ok_or(ProgramError::InvalidInstructionData)?,
        )?;
        Self::try_from_slice(data).map_err(|_| ProgramError::InvalidInstructionData)
    }

    fn validate(&self) -> ProgramResult {
        let valid_amounts = if self.entry_amount == 0 {
            (MIN_ENTRY..=MAX_ENTRY).contains(&self.minimum)
                && (self.maximum == 0 || (self.minimum..=MAX_ENTRY).contains(&self.maximum))
        } else {
            self.entry_amount % MIN_ENTRY == 0
                && self.entry_amount <= MAX_ENTRY
                && self.minimum == 0
                && self.maximum == 0
        };
        if self.anchor < 0
            || self.anchor > i64::MAX - 3_600 - REVEAL_SECONDS
            || !(120..=3_600).contains(&self.duration)
            || self.duration % 60 != 0
            || self.rule > 1
            || !valid_amounts
            || self.question.trim() != self.question
            || self.options.iter().any(|option| option.trim() != option)
        {
            return Err(LongshotError::Configuration.into());
        }
        validate_pool_text(&self.question, &self.options)
    }

    fn active_slot(&self, now: i64) -> Result<(u64, i64), ProgramError> {
        if now < self.anchor {
            return Err(LongshotError::TooEarly.into());
        }
        let duration = i64::from(self.duration);
        let elapsed = now - self.anchor;
        let index = u64::try_from(elapsed / duration).map_err(|_| LongshotError::Configuration)?;
        let closes_at = checked(now.checked_add(duration - elapsed % duration))?;
        Ok((index, closes_at))
    }
}

pub(crate) struct RoundMeta {
    pub series: Pubkey,
    pub index: u64,
    minimum: u64,
    maximum: u64,
}

impl RoundMeta {
    pub(crate) fn decode(data: &[u8]) -> Option<Self> {
        let data = &data[ROUND_META_OFFSET..POLL_CLAIM_COUNT_OFFSET];
        let series = Pubkey::new_from_array(data[..32].try_into().unwrap());
        if series == Pubkey::default() {
            return None;
        }
        Some(Self {
            series,
            index: u64::from_le_bytes(data[32..40].try_into().unwrap()),
            minimum: u64::from_le_bytes(data[40..48].try_into().unwrap()),
            maximum: u64::from_le_bytes(data[48..56].try_into().unwrap()),
        })
    }

    fn save(&self, account: &AccountInfo<'_>) -> ProgramResult {
        let mut data = account.try_borrow_mut_data()?;
        let data = &mut data[ROUND_META_OFFSET..POLL_CLAIM_COUNT_OFFSET];
        data[..32].copy_from_slice(self.series.as_ref());
        data[32..40].copy_from_slice(&self.index.to_le_bytes());
        data[40..48].copy_from_slice(&self.minimum.to_le_bytes());
        data[48..56].copy_from_slice(&self.maximum.to_le_bytes());
        Ok(())
    }

    pub(crate) fn validate_amount(&self, amount: u64) -> ProgramResult {
        if amount < self.minimum || (self.maximum != 0 && amount > self.maximum) {
            return Err(LongshotError::InvalidAmount.into());
        }
        Ok(())
    }
}

pub fn creation_challenge(
    program: &Pubkey,
    creator: &Pubkey,
    series: &Pubkey,
    config_hash: &[u8; 32],
    expiry: i64,
) -> [u8; 32] {
    hashv(&[
        SERIES_DOMAIN,
        program.as_ref(),
        USDC_MINT.as_ref(),
        creator.as_ref(),
        series.as_ref(),
        config_hash,
        &expiry.to_le_bytes(),
    ])
    .to_bytes()
}

pub(crate) fn create(program: &Pubkey, accounts: &[AccountInfo<'_>], args: &[u8]) -> ProgramResult {
    let [payer, creator, series, system, instructions] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let header = args.get(..10).ok_or(ProgramError::InvalidInstructionData)?;
    let expiry = i64::from_le_bytes(header[..8].try_into().unwrap());
    let length = usize::from(u16::from_le_bytes(header[8..10].try_into().unwrap()));
    let config = args
        .get(10..10 + length)
        .ok_or(ProgramError::InvalidInstructionData)?;
    if length > CLOSED_FLOOR_OFFSET - SERIES_HEADER {
        return Err(LongshotError::Configuration.into());
    }
    if Clock::get()?.unix_timestamp >= expiry {
        return Err(LongshotError::StakeApprovalExpired.into());
    }
    SeriesConfig::decode(config)?.validate()?;
    signer(payer)?;
    let vault = read_vault(program, creator)?;
    let config_hash = hash(config).to_bytes();
    verify_passkey(
        program,
        instructions,
        &vault.key,
        &vault.rp_id_hash,
        &vault.origin_hash,
        &creation_challenge(program, creator.key, series.key, &config_hash, expiry),
        &args[10 + length..],
    )?;
    initialize_series(
        program,
        payer,
        creator,
        series,
        system,
        config,
        &config_hash,
    )
}

pub(crate) fn create_wallet(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    config: &[u8],
) -> ProgramResult {
    let [creator, series, system, creator_ata] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    signer(creator)?;
    if creator.owner != &system_program::ID || get_stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    if config.len() > CLOSED_FLOOR_OFFSET - SERIES_HEADER {
        return Err(LongshotError::Configuration.into());
    }
    SeriesConfig::decode(config)?.validate()?;
    require_ata(creator_ata, creator.key)?;
    initialize_series(
        program,
        creator,
        creator,
        series,
        system,
        config,
        &hash(config).to_bytes(),
    )
}

fn initialize_series<'a>(
    program: &Pubkey,
    payer: &AccountInfo<'a>,
    creator: &AccountInfo<'a>,
    series: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    config: &[u8],
    config_hash: &[u8; 32],
) -> ProgramResult {
    let (expected, bump) =
        Pubkey::find_program_address(&[SERIES_SEED, creator.key.as_ref(), config_hash], program);
    require_key(series, &expected)?;
    let space = if cfg!(feature = "drand-settlement-mainnet") {
        SERIES_HEADER + config.len() + SERIES_FOOTER
    } else {
        SERIES_SPACE
    };
    create_pda(
        program,
        payer,
        series,
        system,
        space,
        &[SERIES_SEED, creator.key.as_ref(), config_hash, &[bump]],
    )?;
    let mut data = series.try_borrow_mut_data()?;
    data[0] = SERIES_KIND;
    data[1..33].copy_from_slice(creator.key.as_ref());
    data[33..35].copy_from_slice(&(config.len() as u16).to_le_bytes());
    data[SERIES_HEADER..SERIES_HEADER + config.len()].copy_from_slice(config);
    Ok(())
}

fn read_series(
    program: &Pubkey,
    series: &AccountInfo<'_>,
) -> Result<(Pubkey, SeriesConfig, u64), ProgramError> {
    let size = series.data_len();
    if series.owner != program || !(SERIES_HEADER + SERIES_FOOTER..=SERIES_SPACE).contains(&size) {
        return Err(LongshotError::InvalidAccount.into());
    }
    let data = series.try_borrow_data()?;
    if data[0] != SERIES_KIND {
        return Err(LongshotError::InvalidAccount.into());
    }
    let creator = Pubkey::new_from_array(data[1..33].try_into().unwrap());
    let length = usize::from(u16::from_le_bytes(data[33..35].try_into().unwrap()));
    let floor_offset = size - SERIES_FOOTER;
    let config_end = SERIES_HEADER + length;
    if size != SERIES_SPACE && config_end != floor_offset {
        return Err(LongshotError::InvalidAccount.into());
    }
    let config = data[..floor_offset]
        .get(SERIES_HEADER..config_end)
        .ok_or(LongshotError::InvalidAccount)?;
    let config_hash = hash(config).to_bytes();
    let (expected, _) =
        Pubkey::find_program_address(&[SERIES_SEED, creator.as_ref(), &config_hash], program);
    require_key(series, &expected)?;
    let closed_floor = u64::from_le_bytes(data[floor_offset..].try_into().unwrap());
    Ok((creator, SeriesConfig::decode(config)?, closed_floor))
}

pub(crate) fn advance_closed_floor(
    program: &Pubkey,
    series: &AccountInfo<'_>,
    index: u64,
) -> ProgramResult {
    if !series.is_writable {
        return Err(LongshotError::InvalidAccount.into());
    }
    let (_, _, previous) = read_series(program, series)?;
    let floor = previous.max(checked(index.checked_add(1))?);
    let floor_offset = series.data_len() - SERIES_FOOTER;
    series.try_borrow_mut_data()?[floor_offset..].copy_from_slice(&floor.to_le_bytes());
    Ok(())
}

fn require_funding_prefix(
    program: &Pubkey,
    poll: &Pubkey,
    payer: &Pubkey,
    instructions: &AccountInfo<'_>,
    deferred: bool,
) -> Result<bool, ProgramError> {
    let invalid = LongshotError::ActivationRequiresThree;
    if get_stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT {
        return Err(invalid.into());
    }
    let current = usize::from(load_current_index_checked(instructions)?);
    let count = {
        let data = instructions.try_borrow_data()?;
        usize::from(u16::from_le_bytes(
            data.get(..2).ok_or(invalid)?.try_into().unwrap(),
        ))
    };
    if count == current + 4 + usize::from(deferred) {
        let mut wallets = [Pubkey::default(); 3];
        for slot in 0..wallets.len() {
            let fund = load_instruction_at_checked(current + 1 + slot, instructions)?;
            if fund.program_id != *program || fund.data.first() != Some(&WALLET_FUND_TAG)
                || fund.accounts.len() != 9 || fund.accounts[0].pubkey != *payer
                || !fund.accounts[1].is_signer || fund.accounts[3].pubkey != *poll
                || wallets[..slot].contains(&fund.accounts[1].pubkey)
            {
                return Err(invalid.into());
            }
            wallets[slot] = fund.accounts[1].pubkey;
        }
        return Ok(true);
    }
    #[cfg(feature = "direct-treasury")]
    return Err(invalid.into());

    #[cfg(not(feature = "direct-treasury"))]
    {
        if deferred || count != current + 7 {
            return Err(invalid.into());
        }
        let mut vaults = [Pubkey::default(); 3];
        for slot in 0..3 {
            let proof = load_instruction_at_checked(current + 1 + slot * 2, instructions)?;
            let fund = load_instruction_at_checked(current + 2 + slot * 2, instructions)?;
            if proof.program_id != P256
                || fund.program_id != *program
                || fund.data.first() != Some(&FUND_TAG)
                || fund.accounts.len() != 10
                || fund.accounts[0].pubkey != *payer
                || fund.accounts[3].pubkey != *poll
            {
                return Err(invalid.into());
            }
            let vault = fund.accounts[1].pubkey;
            if vaults[..slot].contains(&vault) {
                return Err(invalid.into());
            }
            vaults[slot] = vault;
        }
        Ok(false)
    }
}

pub(crate) fn activate(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    index: u64,
) -> ProgramResult {
    activate_inner(program, accounts, index, false, false)
}

pub(crate) fn activate_with_cost(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    index: u64,
) -> ProgramResult {
    activate_inner(program, accounts, index, false, true)
}

fn activate_inner(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    index: u64,
    deferred: bool,
    network_costs: bool,
) -> ProgramResult {
    let [payer, series, poll, escrow, mint, token, ata_program, system, fees, _guardians, instructions] =
        accounts
    else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    crate::vault_close::require_rent_sponsor(payer)?;
    require_mint(mint, token)?;
    require_key(
        ata_program,
        &spl_associated_token_account_interface::program::ID,
    )?;
    let (creator, config, closed_floor) = read_series(program, series)?;
    let (active_index, closes_at) = config.active_slot(Clock::get()?.unix_timestamp)?;
    if active_index != index || index < closed_floor {
        return Err(LongshotError::NotOpen.into());
    }
    let index_bytes = index.to_le_bytes();
    let seed = [ROUND_SEED, series.key.as_ref(), &index_bytes];
    let (expected, bump) = Pubkey::find_program_address(&seed, program);
    require_key(poll, &expected)?;
    require_key(escrow, &expected_ata(poll.key))?;
    let from_wallet = require_funding_prefix(program, poll.key, payer.key, instructions, deferred)?;
    if network_costs && !from_wallet {
        return Err(LongshotError::Configuration.into());
    }
    read_fee_config(program, fees)?;
    #[cfg(not(feature = "drand-verifier"))]
    crate::guardian::read_guardian_config(program, _guardians)?;
    #[cfg(feature = "drand-settlement-mainnet")]
    crate::epoch_stakes::require_current_snapshot(_guardians)?;
    if from_wallet && poll.owner == program {
        let existing = read_poll(program, poll)?;
        let metadata = RoundMeta::decode(&poll.try_borrow_data()?);
        if existing.mode != MODE || existing.nonce != index || existing.network_cost_enabled() != network_costs
            || metadata.is_none_or(|round| round.series != *series.key || round.index != index)
        {
            return Err(LongshotError::InvalidAccount.into());
        }
        return require_ata(escrow, poll.key);
    }
    create_pda(
        program,
        payer,
        poll,
        system,
        SPONSORED_POLL_SPACE,
        &[seed[0], seed[1], seed[2], &[bump]],
    )?;
    create_round_escrow(payer, poll, escrow, mint, token, ata_program, system)?;
    save_poll(
        poll,
        &Poll {
            kind: POLL_KIND,
            creator: creator.to_bytes(),
            nonce: index,
            bump,
            rule: config.rule,
            entry_amount: config.entry_amount,
            mode: MODE,
            target: if network_costs { crate::vault_round::NETWORK_COST_ENABLED } else { 0 },
            closes_at,
            reveal_deadline: checked(closes_at.checked_add(REVEAL_SECONDS))?,
            status: OPEN,
            total: 0,
            entry_count: 0,
            reveal_count: 0,
            stakes: [0; 6],
            question: config.question,
            options: config.options,
        },
    )?;
    RoundMeta {
        series: *series.key,
        index,
        minimum: config.minimum,
        maximum: config.maximum,
    }
    .save(poll)?;
    poll.try_borrow_mut_data()?[POLL_SPACE..SPONSORED_POLL_SPACE]
        .copy_from_slice(payer.key.as_ref());
    Ok(())
}

fn publication_message<'a>(
    question: &str,
    series: &Pubkey,
    program: &Pubkey,
    output: &'a mut [u8; MAX_PUBLICATION_MESSAGE_LEN],
) -> Result<&'a [u8], ProgramError> {
    let mut length = 0;
    for (text, address) in [
        (PUBLICATION_PROMPT, None),
        (question.as_bytes(), None),
        (POOL_LABEL, Some(series)),
        (PROGRAM_LABEL, Some(program)),
    ] {
        let end = length + text.len();
        output
            .get_mut(length..end)
            .ok_or(ProgramError::InvalidInstructionData)?
            .copy_from_slice(text);
        length = end;
        if let Some(address) = address {
            // Use the same alphabet and encoder as Pubkey's Display implementation.
            length += bs58::encode(address.to_bytes())
                .onto(&mut output[length..])
                .map_err(|_| ProgramError::InvalidInstructionData)?;
        }
    }
    Ok(&output[..length])
}

pub(crate) fn create_and_activate(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
    network_costs: bool,
) -> ProgramResult {
    let [payer, series, poll, _, _, _, _, system, _, _, instructions, creator] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let (index, config) = args.split_at_checked(8).ok_or(ProgramError::InvalidInstructionData)?;
    if config.len() > CLOSED_FLOOR_OFFSET - SERIES_HEADER || poll.owner == program {
        return Err(LongshotError::Configuration.into());
    }
    let settings = SeriesConfig::decode(config)?;
    settings.validate()?;
    if get_stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT {
        return Err(LongshotError::NotOpen.into());
    }
    let current = usize::from(load_current_index_checked(instructions)?);
    let proof = load_instruction_at_checked(
        current.checked_sub(1).ok_or(ProgramError::InvalidInstructionData)?,
        instructions,
    )?;
    let payment = load_instruction_at_checked(current + 4, instructions)?;
    if payment.program_id != *program || payment.data.first() != Some(&SETUP_PAYMENT_TAG) ||
        payment.accounts.get(1).map(|key| &key.pubkey) != Some(poll.key)
    {
        return Err(LongshotError::ActivationRequiresThree.into());
    }
    let mut message = [0; MAX_PUBLICATION_MESSAGE_LEN];
    let message = publication_message(&settings.question, series.key, program, &mut message)?;
    if verified_key(&proof, message)? != creator.key.to_bytes() {
        return Err(ProgramError::InvalidInstructionData);
    }
    crate::vault_close::require_rent_sponsor(payer)?;
    initialize_series(program, payer, creator, series, system, config, &hash(config).to_bytes())?;
    activate_inner(program, &accounts[..11], u64::from_le_bytes(index.try_into().unwrap()), true, network_costs)
}

pub(crate) fn pay_setup(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    args: &[u8],
) -> ProgramResult {
    let [payer, poll_account, escrow, mint, token, fees, treasury, treasury_ata,
        instructions, first, second, third] = accounts else {
        return Err(ProgramError::NotEnoughAccountKeys);
    };
    let share = u64::from_le_bytes(args.try_into().map_err(|_| ProgramError::InvalidInstructionData)?);
    if !(1..=MAX_SETUP_SHARE).contains(&share) || get_stack_height() != TRANSACTION_LEVEL_STACK_HEIGHT {
        return Err(LongshotError::Configuration.into());
    }
    let current = usize::from(load_current_index_checked(instructions)?);
    let activation = load_instruction_at_checked(
        current.checked_sub(4).ok_or(ProgramError::InvalidInstructionData)?, instructions,
    )?;
    if activation.program_id != *program || !matches!(activation.data.first(), Some(&DEFERRED_CREATE_TAG) | Some(&DEFERRED_COST_CREATE_TAG)) ||
        activation.accounts.get(0).map(|key| &key.pubkey) != Some(payer.key) ||
        activation.accounts.get(2).map(|key| &key.pubkey) != Some(poll_account.key)
    {
        return Err(LongshotError::ActivationRequiresThree.into());
    }
    let mut poll = read_poll(program, poll_account)?;
    if poll.mode != MODE || poll.entry_count != 3 || poll.reveal_count != 0 || poll.target & !crate::vault_round::NETWORK_COST_ENABLED != 0 {
        return Err(LongshotError::Configuration.into());
    }
    let meta = RoundMeta::decode(&poll_account.try_borrow_data()?).ok_or(LongshotError::Configuration)?;
    let config = read_fee_config(program, fees)?;
    require_key(treasury, &Pubkey::new_from_array(config.treasury))?;
    require_ata(treasury_ata, treasury.key)?;
    require_ata(escrow, poll_account.key)?;
    require_mint(mint, token)?;
    for (slot, account) in [first, second, third].into_iter().enumerate() {
        let funding = load_instruction_at_checked(current - 3 + slot, instructions)?;
        if funding.accounts.get(4).map(|key| &key.pubkey) != Some(account.key) {
            return Err(LongshotError::InvalidAccount.into());
        }
        let mut entry = read_entry(program, account, poll_account.key, &funding.accounts[1].pubkey, MODE)?;
        if entry.amount <= share || entry.paid_setup() {
            return Err(LongshotError::Configuration.into());
        }
        entry.mark_setup();
        save(account, &entry)?;
    }
    let bytes = meta.index.to_le_bytes();
    let bump = [poll.bump];
    transfer(escrow, mint, treasury_ata, poll_account, token, share * 3,
        Some(&[ROUND_SEED, meta.series.as_ref(), &bytes, &bump]))?;
    poll.target |= share << 2;
    save_poll(poll_account, &poll)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publication_message_matches_the_wallet_signing_format() {
        let program = Pubkey::new_from_array([u8::MAX; 32]);
        let max_question = format!("{}é", "a".repeat(MAX_POOL_QUESTION_BYTES - "é".len()));
        for question in ["Will বাংলা win?\nReply with 🚀", &max_question] {
            for leading_zeros in 0..=32 {
                let mut series_bytes = [u8::MAX; 32];
                series_bytes[..leading_zeros].fill(0);
                let series = Pubkey::new_from_array(series_bytes);
                let expected = format!(
                    "Publish this pool on By a Longshot.\n{question}\nPool: {series}\nProgram: {program}"
                );
                let mut output = [0; MAX_PUBLICATION_MESSAGE_LEN];
                let actual = publication_message(question, &series, &program, &mut output).unwrap();
                assert_eq!(actual, expected.as_bytes());
            }
        }
    }
}
