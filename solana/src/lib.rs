use borsh::{BorshDeserialize, BorshSerialize};
use solana_program::{
    account_info::{next_account_info, AccountInfo},
    clock::Clock,
    entrypoint::ProgramResult,
    hash::hashv,
    program::{invoke, invoke_signed},
    program_error::ProgramError,
    program_pack::Pack,
    pubkey::Pubkey,
    rent::Rent,
    sysvar::Sysvar,
};
#[cfg(not(feature = "direct-treasury"))]
use solana_system_interface::instruction as system_instruction;
use solana_system_interface::program as system_program;
use spl_associated_token_account_interface::{address, instruction as ata_instruction};
use spl_token::state::{Account as TokenAccount, Mint};

#[cfg(all(
    feature = "drand-verifier",
    not(any(feature = "drand-settlement-mainnet", feature = "drand-settlement-devnet"))
))]
compile_error!("Choose a network-specific drand verifier.");
#[cfg(all(feature = "mainnet", feature = "drand-settlement-devnet"))]
compile_error!("The Devnet verifier cannot be built for mainnet.");
#[cfg(all(feature = "managed-wallet", feature = "drand-verifier"))]
compile_error!("The managed wallet deployment uses enrolled reveal keys.");

#[cfg(any(feature = "drand-verifier", feature = "drand-proof-devnet"))]
mod drand_timestamp;
#[cfg(feature = "drand-verifier")]
mod drand_finality;
#[cfg(feature = "drand-verifier")]
mod drand_settlement;
#[cfg(feature = "drand-prepared")]
mod epoch_stakes;
#[cfg(feature = "drand-prepared")]
mod epoch_voters;
#[cfg(feature = "drand-prepared")]
mod drand_ancestry;
#[cfg(feature = "direct-treasury")]
mod escrow_cpi;
#[cfg(any(test, feature = "direct-treasury"))]
mod escrow_codec;
#[cfg(any(test, all(target_os = "solana", feature = "direct-treasury")))]
mod escrow_text;
#[cfg(feature = "direct-treasury")]
use escrow_cpi as system_instruction;
pub mod guardian;
mod passkey;
mod release;
pub mod series;
pub mod vault;
pub mod vault_close;
mod vault_payout;
mod vault_prune;
pub mod vault_recovery;
pub mod vault_round;

#[cfg(not(feature = "no-entrypoint"))]
solana_program::entrypoint!(process_instruction);

// The SBF runtime aborts after this hook returns. Omitting the formatted panic
// message keeps the deployable escrow smaller while preserving rollback.
#[cfg(all(not(feature = "no-entrypoint"), feature = "custom-panic", target_os = "solana"))]
#[no_mangle]
fn custom_panic(_: &core::panic::PanicInfo<'_>) {}

#[cfg(all(not(feature = "mainnet"), not(feature = "drand-settlement-devnet")))]
pub const USDC_MINT: Pubkey =
    solana_program::pubkey!("4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU");
#[cfg(all(not(feature = "mainnet"), feature = "drand-settlement-devnet"))]
pub const USDC_MINT: Pubkey =
    solana_program::pubkey!("2opsmRjLwfvn7SQDy5DttkEkY9sQYoVhgXBPPqsMFDN1");
#[cfg(feature = "mainnet")]
pub const USDC_MINT: Pubkey =
    solana_program::pubkey!("EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v");
pub const POLL_SPACE: usize = 768;
pub const POLL_CLAIM_COUNT_OFFSET: usize = POLL_SPACE - 8;
pub const ENTRY_SPACE: usize = 115;
pub const DOMAIN: &[u8] = b"longshot:v1:choice";
pub const REVEAL_SECONDS: i64 = 600;
const POLL_KIND: u8 = 1;
const ENTRY_KIND: u8 = 2;
const OPEN: u8 = 0;
const SETTLED: u8 = 1;
const REFUNDED: u8 = 2;
pub(crate) const LOCKED: u8 = 3;
const UNREVEALED: u8 = u8::MAX;
const MAX_ENTRY: u64 = 1_000_000 * 1_000_000;
const MAX_POOL: u64 = 1_000_000_000 * 1_000_000;
const MAX_POOL_QUESTION_BYTES: usize = 160;
const MAX_POOL_OPTIONS: usize = 6;
const MAX_POOL_OPTION_BYTES: usize = 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum LongshotError {
    Configuration = 1,
    InvalidAccount = 2,
    AlreadyExists = 3,
    NotOpen = 4,
    InvalidAmount = 5,
    RevealClosed = 6,
    InvalidReveal = 7,
    TooEarly = 8,
    AlreadyClaimed = 9,
    VaultNonceMismatch = 10,
    WithdrawalExpired = 11,
    ActivationRequiresThree = 12,
    StakeApprovalExpired = 13,
}

impl From<LongshotError> for ProgramError {
    fn from(error: LongshotError) -> Self {
        Self::Custom(error as u32)
    }
}

#[derive(BorshDeserialize, BorshSerialize, Debug, PartialEq, Eq)]
pub struct Poll {
    pub kind: u8,
    pub creator: [u8; 32],
    pub nonce: u64,
    pub bump: u8,
    pub rule: u8,
    pub entry_amount: u64,
    pub mode: u8,
    pub target: u64,
    pub closes_at: i64,
    pub reveal_deadline: i64,
    pub status: u8,
    pub total: u64,
    pub entry_count: u64,
    pub reveal_count: u64,
    pub stakes: [u64; 6],
    #[cfg_attr(feature = "direct-treasury", borsh(deserialize_with = "crate::escrow_codec::read_text"))]
    pub question: String,
    #[cfg_attr(feature = "direct-treasury", borsh(deserialize_with = "crate::escrow_codec::read_texts"))]
    pub options: Vec<String>,
}

#[derive(BorshDeserialize, BorshSerialize, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: u8,
    pub poll: [u8; 32],
    pub wallet: [u8; 32],
    pub commitment: [u8; 32],
    pub amount: u64,
    pub choice: u8,
    pub revealed_offset: u64,
    #[cfg_attr(feature = "direct-treasury", borsh(deserialize_with = "crate::escrow_codec::read_bool"))]
    pub claimed: bool,
}

impl Entry {
    // Stake offsets are bounded by MAX_POOL, leaving the marker bit free.
    const SETUP_MARKER: u64 = 1 << 63;

    fn paid_setup(&self) -> bool {
        self.revealed_offset & Self::SETUP_MARKER != 0
    }

    fn mark_setup(&mut self) {
        self.revealed_offset |= Self::SETUP_MARKER;
    }

    fn payout_offset(&self) -> u64 {
        self.revealed_offset & !Self::SETUP_MARKER
    }
}

#[derive(BorshDeserialize, BorshSerialize)]
pub struct CreateArgs {
    pub nonce: u64,
    pub rule: u8,
    pub entry_amount: u64,
    pub mode: u8,
    pub target: u64,
    pub duration_seconds: u32,
    pub question: String,
    pub options: Vec<String>,
}

impl CreateArgs {
    fn decode(data: &[u8]) -> Result<Self, ProgramError> {
        check_pool_text(data.get(30..).ok_or(ProgramError::InvalidInstructionData)?)?;
        let mut args =
            Self::try_from_slice(data).map_err(|_| ProgramError::InvalidInstructionData)?;
        args.question = args.question.trim().to_owned();
        for option in &mut args.options {
            *option = option.trim().to_owned();
        }
        args.validate()?;
        Ok(args)
    }

    fn validate(&self) -> ProgramResult {
        if self.rule > 1
            || self.mode > vault_round::MODE
            || !(120..=3_600).contains(&self.duration_seconds)
            || self.duration_seconds % 60 != 0
            || self.entry_amount > MAX_ENTRY
            || (self.mode == vault_round::MODE && self.entry_amount % 1_000_000 != 0)
        {
            return Err(LongshotError::Configuration.into());
        }
        validate_pool_text(&self.question, &self.options)?;
        let valid_target = if self.mode != 1 {
            self.target == 0
        } else {
            (1..=MAX_POOL).contains(&self.target)
                && (self.entry_amount == 0
                    || (self.target % self.entry_amount == 0
                        && self.target / self.entry_amount >= 2))
        };
        if !valid_target {
            return Err(LongshotError::Configuration.into());
        }
        Ok(())
    }
}

fn check_pool_text(mut fields: &[u8]) -> ProgramResult {
    // Bound allocations before reading variable-size fields on the SBF heap.
    fn string_field<'a>(fields: &mut &'a [u8], max: usize) -> ProgramResult {
        let length =
            u32::deserialize(fields).map_err(|_| ProgramError::InvalidInstructionData)? as usize;
        if length > max {
            return Err(LongshotError::Configuration.into());
        }
        *fields = fields
            .get(length..)
            .ok_or(ProgramError::InvalidInstructionData)?;
        Ok(())
    }
    string_field(&mut fields, MAX_POOL_QUESTION_BYTES)?;
    let count = u32::deserialize(&mut fields).map_err(|_| ProgramError::InvalidInstructionData)?;
    if !(2..=MAX_POOL_OPTIONS as u32).contains(&count) {
        return Err(LongshotError::Configuration.into());
    }
    for _ in 0..count {
        string_field(&mut fields, MAX_POOL_OPTION_BYTES)?;
    }
    Ok(())
}

fn validate_pool_text(question: &str, options: &[String]) -> ProgramResult {
    if question.is_empty() || options.iter().any(String::is_empty) {
        return Err(LongshotError::Configuration.into());
    }
    #[cfg(all(target_os = "solana", feature = "direct-treasury"))]
    let has_duplicate = escrow_text::has_duplicate_options(options)
        .ok_or(LongshotError::Configuration)?;
    #[cfg(not(all(target_os = "solana", feature = "direct-treasury")))]
    let has_duplicate = {
        let normalized: Vec<_> = options.iter().map(|option| option.to_lowercase()).collect();
        normalized
            .iter()
            .enumerate()
            .any(|(index, option)| normalized[..index].contains(option))
    };
    if has_duplicate {
        return Err(LongshotError::Configuration.into());
    }
    Ok(())
}

impl Poll {
    fn accepts_settlement(&self) -> bool {
        if self.mode == vault_round::MODE {
            #[cfg(feature = "drand-verifier")]
            if self.status == drand_settlement::AUTHORIZED {
                return true;
            }
            return matches!(self.status, OPEN | LOCKED);
        }
        self.status == OPEN
    }

    fn accepts_reveal(&self) -> bool {
        if self.mode == vault_round::MODE {
            #[cfg(feature = "drand-verifier")]
            return self.status == drand_settlement::AUTHORIZED;
            // Old close markers may belong to rounds still marked OPEN.
            // Guardian reveals also validate the marker against the round.
            #[cfg(not(feature = "drand-verifier"))]
            return matches!(self.status, OPEN | LOCKED);
        }
        self.status == OPEN
    }

    fn accept(&mut self, now: i64, amount: u64) -> ProgramResult {
        if self.status != OPEN
            || now >= self.closes_at
            || (self.mode == 1 && self.total == self.target)
        {
            return Err(LongshotError::NotOpen.into());
        }
        let new_total = checked(self.total.checked_add(amount))?;
        if !(1..=MAX_ENTRY).contains(&amount)
            || (self.entry_amount != 0 && amount != self.entry_amount)
            || (self.mode == vault_round::MODE && amount < 1_000_000)
            || new_total > MAX_POOL
            || (self.mode == 1 && new_total > self.target)
        {
            return Err(LongshotError::InvalidAmount.into());
        }
        if self.mode == 1 && new_total == self.target {
            self.closes_at = now;
            self.reveal_deadline = checked(now.checked_add(REVEAL_SECONDS))?;
        }
        self.total = new_total;
        self.entry_count = checked(self.entry_count.checked_add(1))?;
        Ok(())
    }

    fn reveal(
        &mut self,
        now: i64,
        poll: &Pubkey,
        entry: &mut Entry,
        choice: u8,
        salt: &[u8; 32],
    ) -> ProgramResult {
        self.reveal_checked(now, entry, choice, |entry| {
            entry.commitment == commitment(poll, &entry.wallet, choice, salt)
        })
    }

    #[cfg(feature = "verifiable-wallet-seal")]
    fn reveal_attested_seal(
        &mut self,
        now: i64,
        entry: &mut Entry,
        choice: u8,
        envelope_digest: &[u8; 32],
    ) -> ProgramResult {
        self.reveal_checked(now, entry, choice, |entry| entry.commitment == *envelope_digest)
    }

    #[inline(always)]
    fn reveal_checked(
        &mut self,
        now: i64,
        entry: &mut Entry,
        choice: u8,
        matches_commitment: impl FnOnce(&Entry) -> bool,
    ) -> ProgramResult {
        if !self.accepts_reveal()
            || now < self.closes_at
            || now >= self.reveal_deadline
            || (self.mode == 1 && self.total != self.target)
        {
            return Err(LongshotError::RevealClosed.into());
        }
        if choice as usize >= self.options.len()
            || entry.choice != UNREVEALED
            || !matches_commitment(entry)
        {
            return Err(LongshotError::InvalidReveal.into());
        }
        let stake = &mut self.stakes[choice as usize];
        entry.choice = choice;
        let paid_setup = self.mode == vault_round::MODE && entry.paid_setup();
        entry.revealed_offset = *stake;
        if paid_setup {
            entry.mark_setup();
            self.target = checked(self.target.checked_add(1))?;
        }
        *stake = checked(stake.checked_add(entry.amount))?;
        self.reveal_count = checked(self.reveal_count.checked_add(1))?;
        Ok(())
    }

    fn settle(&mut self, now: i64) -> ProgramResult {
        if !self.accepts_settlement() {
            return Ok(());
        }
        if now < self.closes_at {
            return Err(LongshotError::TooEarly.into());
        }
        let underfilled = self.mode == 1 && self.total != self.target;
        let missing_reveals = self.reveal_count != self.entry_count;
        let vault_pool = self.mode == vault_round::MODE;
        let below_minimum = vault_pool && self.entry_count < 3;
        if !underfilled && !below_minimum && missing_reveals && now < self.reveal_deadline {
            return Err(LongshotError::TooEarly.into());
        }
        let funded_choices = self.stakes.iter().filter(|&&stake| stake > 0).count();
        let mut funded = self.stakes.iter().filter(|&&stake| stake > 0);
        let draw = vault_pool
            && funded
                .next()
                .is_some_and(|first| funded.all(|stake| stake == first));
        // Paying a partially revealed round lets a relayer choose which funded
        // entries count after seeing their answers. Refund the complete round.
        self.status = if underfilled || below_minimum || missing_reveals || funded_choices < 2 || draw {
            REFUNDED
        } else {
            SETTLED
        };
        Ok(())
    }

    // Timed vault rounds use the unused target field for the one-time setup share
    // and a two-bit count of how many of those three initial entries revealed.
    fn setup_share(&self) -> u64 {
        if self.mode == vault_round::MODE { (self.target >> 2) & 0x7ffff } else { 0 }
    }

    fn network_cost_enabled(&self) -> bool {
        self.mode == vault_round::MODE && self.target & vault_round::NETWORK_COST_ENABLED != 0
    }

    fn network_cost(&self) -> u64 {
        if self.network_cost_enabled() {
            (self.target & !vault_round::NETWORK_COST_ENABLED) >> vault_round::NETWORK_COST_SHIFT
        } else {
            0
        }
    }

    fn payout(&self, entry: &Entry) -> Result<u64, ProgramError> {
        self.payout_with_offset(entry, 0)
    }

    fn payout_with_offset(&self, entry: &Entry, funded_offset: u64) -> Result<u64, ProgramError> {
        let returned = || checked(entry.amount.checked_sub(if entry.paid_setup() {
            self.setup_share()
        } else {
            0
        }));
        match self.status {
            SETTLED => {}
            REFUNDED => {
                let amount = returned()?;
                let cost = u128::from(self.network_cost());
                if cost == 0 {
                    return Ok(amount);
                }
                let end = checked(funded_offset.checked_add(entry.amount))?;
                if end > self.total || self.total == 0 {
                    return Err(LongshotError::InvalidAccount.into());
                }
                let total = u128::from(self.total);
                let share = u128::from(end) * cost / total - u128::from(funded_offset) * cost / total;
                return checked(amount.checked_sub(share as u64));
            }
            _ => return Err(LongshotError::TooEarly.into()),
        }
        if self.mode == vault_round::MODE && entry.choice == UNREVEALED {
            return returned();
        }
        let min = self
            .stakes
            .iter()
            .copied()
            .filter(|&value| value != 0)
            .min()
            .ok_or(LongshotError::InvalidAccount)?;
        let eligible = |stake| stake > 0 && (self.rule == 1 || stake == min);
        let choice = entry.choice as usize;
        let stake = *self
            .stakes
            .get(choice)
            .ok_or(LongshotError::InvalidAccount)?;
        if !eligible(stake) {
            return Ok(0);
        }

        // The earliest option indexes receive one extra base unit when the pool is indivisible.
        let groups = self.stakes.iter().filter(|&&value| eligible(value)).count() as u64;
        let rank = self.stakes[..choice]
            .iter()
            .filter(|&&value| eligible(value))
            .count() as u64;
        let total = if self.mode == vault_round::MODE {
            self.stakes
                .iter()
                .try_fold(0u64, |sum, stake| checked(sum.checked_add(*stake)))
                .and_then(|total| checked(total.checked_sub(self.setup_share() * (self.target & 3) + self.network_cost())))?
        } else {
            self.total
        };
        let share = total / groups + u64::from(rank < total % groups);
        // Cumulative quotients telescope to the exact option share, without enumeration at claim.
        let start = u128::from(entry.payout_offset());
        let end = start + u128::from(entry.amount);
        let stake = u128::from(stake);
        let share = u128::from(share);
        if end > stake {
            return Err(LongshotError::InvalidAccount.into());
        }
        Ok((end * share / stake - start * share / stake) as u64)
    }
}

pub fn commitment(poll: &Pubkey, wallet: &[u8; 32], choice: u8, salt: &[u8; 32]) -> [u8; 32] {
    hashv(&[DOMAIN, poll.as_ref(), wallet, &[choice], salt]).to_bytes()
}

fn checked<T>(value: Option<T>) -> Result<T, ProgramError> {
    value.ok_or(ProgramError::ArithmeticOverflow)
}

fn signer(account: &AccountInfo<'_>) -> ProgramResult {
    if !account.is_signer {
        return Err(ProgramError::MissingRequiredSignature);
    }
    Ok(())
}

fn require_key(account: &AccountInfo<'_>, expected: &Pubkey) -> ProgramResult {
    if account.key != expected {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(())
}

fn read_poll(program: &Pubkey, account: &AccountInfo<'_>) -> Result<Poll, ProgramError> {
    if account.owner != program
        || ![POLL_SPACE, series::SPONSORED_POLL_SPACE].contains(&account.data_len())
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    let data = account.try_borrow_data()?;
    let mut bytes = &data[..series::ROUND_META_OFFSET];
    let poll = Poll::deserialize(&mut bytes).map_err(|_| LongshotError::InvalidAccount)?;
    let clock_slot = poll.nonce.to_le_bytes();
    let bump = [poll.bump];
    let round = series::RoundMeta::decode(&data);
    let seeds = match &round {
        Some(round) if poll.mode == vault_round::MODE && poll.nonce == round.index => [
            series::ROUND_SEED,
            round.series.as_ref(),
            &clock_slot,
            &bump,
        ],
        Some(_) => return Err(LongshotError::InvalidAccount.into()),
        None if data.len() == POLL_SPACE => [b"poll".as_slice(), &poll.creator, &clock_slot, &bump],
        None => return Err(LongshotError::InvalidAccount.into()),
    };
    let expected = Pubkey::create_program_address(&seeds, program)
        .map_err(|_| LongshotError::InvalidAccount)?;
    if poll.kind != POLL_KIND || account.key != &expected {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(poll)
}

fn read_entry(
    program: &Pubkey,
    account: &AccountInfo<'_>,
    poll: &Pubkey,
    wallet: &Pubkey,
    mode: u8,
) -> Result<Entry, ProgramError> {
    let expected =
        Pubkey::find_program_address(&[b"entry", poll.as_ref(), wallet.as_ref()], program).0;
    let valid_size = if mode == vault_round::MODE {
        [
            vault_round::VAULT_ENTRY_PROTOTYPE_SPACE,
            vault_round::VAULT_ENTRY_SPACE,
            vault_round::NETWORK_ENTRY_SPACE,
        ]
        .contains(&account.data_len())
    } else {
        account.data_len() == ENTRY_SPACE
    };
    if account.owner != program || account.executable || !valid_size || account.key != &expected {
        return Err(LongshotError::InvalidAccount.into());
    }
    let entry = Entry::try_from_slice(&account.try_borrow_data()?[..ENTRY_SPACE])
        .map_err(|_| LongshotError::InvalidAccount)?;
    if entry.kind != ENTRY_KIND
        || entry.poll != poll.to_bytes()
        || entry.wallet != wallet.to_bytes()
    {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(entry)
}

fn save<T: BorshSerialize>(account: &AccountInfo<'_>, value: &T) -> ProgramResult {
    let mut data = account.try_borrow_mut_data()?;
    let mut writer = &mut data[..];
    value
        .serialize(&mut writer)
        .map_err(|_| ProgramError::AccountDataTooSmall)
}

fn save_poll(account: &AccountInfo<'_>, poll: &Poll) -> ProgramResult {
    let mut data = account.try_borrow_mut_data()?;
    let mut writer = data
        .get_mut(..series::ROUND_META_OFFSET)
        .ok_or(ProgramError::AccountDataTooSmall)?;
    poll.serialize(&mut writer)
        .map_err(|_| ProgramError::AccountDataTooSmall)
}

fn create_pda<'a>(
    program: &Pubkey,
    payer: &AccountInfo<'a>,
    account: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
    space: usize,
    seeds: &[&[u8]],
) -> ProgramResult {
    require_key(system, &system_program::ID)?;
    if account.owner != &system_program::ID || !account.data_is_empty() {
        return Err(LongshotError::AlreadyExists.into());
    }
    let rent = Rent::get()?.minimum_balance(space).max(1);
    if account.lamports() == 0 {
        let ix =
            system_instruction::create_account(payer.key, account.key, rent, space as u64, program);
        return invoke_signed(
            &ix,
            &[payer.clone(), account.clone(), system.clone()],
            &[seeds],
        );
    }

    // A third party can transfer lamports to a PDA before initialization.
    let topup = rent.saturating_sub(account.lamports());
    if topup > 0 {
        let ix = system_instruction::transfer(payer.key, account.key, topup);
        invoke(&ix, &[payer.clone(), account.clone(), system.clone()])?;
    }
    let shared = &[account.clone(), system.clone()];
    invoke_signed(
        &system_instruction::allocate(account.key, space as u64),
        shared,
        &[seeds],
    )?;
    invoke_signed(
        &system_instruction::assign(account.key, program),
        shared,
        &[seeds],
    )
}

fn require_mint(mint: &AccountInfo<'_>, token: &AccountInfo<'_>) -> ProgramResult {
    require_key(token, &spl_token::ID)?;
    require_key(mint, &USDC_MINT)?;
    if mint.owner != &spl_token::ID || Mint::unpack(&mint.try_borrow_data()?)?.decimals != 6 {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(())
}

fn expected_ata(owner: &Pubkey) -> Pubkey {
    address::get_associated_token_address_with_program_id(owner, &USDC_MINT, &spl_token::ID)
}

fn require_ata(account: &AccountInfo<'_>, owner: &Pubkey) -> ProgramResult {
    require_key(account, &expected_ata(owner))?;
    owned_usdc_account(account, owner).map(|_| ())
}

fn owned_usdc_account(account: &AccountInfo<'_>, owner: &Pubkey) -> Result<TokenAccount, ProgramError> {
    if account.owner != &spl_token::ID {
        return Err(LongshotError::InvalidAccount.into());
    }
    let data = TokenAccount::unpack(&account.try_borrow_data()?)?;
    if data.owner != *owner || data.mint != USDC_MINT {
        return Err(LongshotError::InvalidAccount.into());
    }
    Ok(data)
}

fn transfer<'a>(
    source: &AccountInfo<'a>,
    mint: &AccountInfo<'a>,
    destination: &AccountInfo<'a>,
    authority: &AccountInfo<'a>,
    token: &AccountInfo<'a>,
    amount: u64,
    seeds: Option<&[&[u8]]>,
) -> ProgramResult {
    // Classic SPL Token accepts a self-transfer without moving any USDC.
    #[cfg(feature = "direct-treasury")]
    if source.key == destination.key {
        return Err(LongshotError::InvalidAccount.into());
    }
    #[cfg(feature = "direct-treasury")]
    let ix = escrow_cpi::transfer_checked(
        token.key, source.key, mint.key, destination.key, authority.key, amount, 6,
    )?;
    #[cfg(not(feature = "direct-treasury"))]
    let ix = spl_token::instruction::transfer_checked(
        token.key,
        source.key,
        mint.key,
        destination.key,
        authority.key,
        &[],
        amount,
        6,
    )?;
    let accounts = &[
        source.clone(),
        mint.clone(),
        destination.clone(),
        authority.clone(),
        token.clone(),
    ];
    if let Some(seeds) = seeds {
        return invoke_signed(&ix, accounts, &[seeds]);
    }
    invoke(&ix, accounts)
}

fn create(program: &Pubkey, accounts: &[AccountInfo<'_>], args: CreateArgs) -> ProgramResult {
    let mut iter = accounts.iter();
    let payer = next_account_info(&mut iter)?;
    let account = next_account_info(&mut iter)?;
    let vault = next_account_info(&mut iter)?;
    let mint = next_account_info(&mut iter)?;
    let token = next_account_info(&mut iter)?;
    let ata_program = next_account_info(&mut iter)?;
    let system = next_account_info(&mut iter)?;
    signer(payer)?;
    let creator = if args.mode == vault_round::MODE {
        let vault = next_account_info(&mut iter)?;
        vault::read_vault(program, vault)?;
        vault_payout::read_fee_config(program, next_account_info(&mut iter)?)?;
        guardian::read_guardian_config(program, next_account_info(&mut iter)?)?;
        vault
    } else {
        payer
    };
    require_mint(mint, token)?;
    require_key(
        ata_program,
        &spl_associated_token_account_interface::program::ID,
    )?;
    let nonce = args.nonce.to_le_bytes();
    let (expected, bump) =
        Pubkey::find_program_address(&[b"poll", creator.key.as_ref(), &nonce], program);
    require_key(account, &expected)?;
    require_key(vault, &expected_ata(account.key))?;
    let seeds: &[&[u8]] = &[b"poll", creator.key.as_ref(), &nonce, &[bump]];
    create_pda(program, payer, account, system, POLL_SPACE, seeds)?;

    create_round_escrow(payer, account, vault, mint, token, ata_program, system)?;
    let closes_at = checked(
        Clock::get()?
            .unix_timestamp
            .checked_add(i64::from(args.duration_seconds)),
    )?;
    let poll = Poll {
        kind: POLL_KIND,
        creator: creator.key.to_bytes(),
        nonce: args.nonce,
        bump,
        rule: args.rule,
        entry_amount: args.entry_amount,
        mode: args.mode,
        target: args.target,
        closes_at,
        reveal_deadline: checked(closes_at.checked_add(REVEAL_SECONDS))?,
        status: OPEN,
        total: 0,
        entry_count: 0,
        reveal_count: 0,
        stakes: [0; 6],
        question: args.question,
        options: args.options,
    };
    save_poll(account, &poll)
}

fn create_round_escrow<'a>(
    payer: &AccountInfo<'a>,
    poll: &AccountInfo<'a>,
    escrow: &AccountInfo<'a>,
    mint: &AccountInfo<'a>,
    token: &AccountInfo<'a>,
    ata_program: &AccountInfo<'a>,
    system: &AccountInfo<'a>,
) -> ProgramResult {
    let ix = ata_instruction::create_associated_token_account_idempotent(
        payer.key, poll.key, mint.key, token.key,
    );
    invoke(
        &ix,
        &[
            payer.clone(),
            escrow.clone(),
            poll.clone(),
            mint.clone(),
            system.clone(),
            token.clone(),
            ata_program.clone(),
        ],
    )?;
    require_ata(escrow, poll.key)
}

fn deposit(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    amount: u64,
    commitment: [u8; 32],
) -> ProgramResult {
    let mut iter = accounts.iter();
    let wallet = next_account_info(&mut iter)?;
    let poll_account = next_account_info(&mut iter)?;
    let entry_account = next_account_info(&mut iter)?;
    let source = next_account_info(&mut iter)?;
    let vault = next_account_info(&mut iter)?;
    let mint = next_account_info(&mut iter)?;
    let token = next_account_info(&mut iter)?;
    let system = next_account_info(&mut iter)?;
    signer(wallet)?;
    require_mint(mint, token)?;
    require_ata(source, wallet.key)?;
    require_ata(vault, poll_account.key)?;
    let mut poll = read_poll(program, poll_account)?;
    if poll.mode == vault_round::MODE {
        return Err(LongshotError::Configuration.into());
    }
    let (expected, bump) = Pubkey::find_program_address(
        &[b"entry", poll_account.key.as_ref(), wallet.key.as_ref()],
        program,
    );
    require_key(entry_account, &expected)?;
    poll.accept(Clock::get()?.unix_timestamp, amount)?;
    let seeds: &[&[u8]] = &[
        b"entry",
        poll_account.key.as_ref(),
        wallet.key.as_ref(),
        &[bump],
    ];
    create_pda(program, wallet, entry_account, system, ENTRY_SPACE, seeds)?;
    transfer(source, mint, vault, wallet, token, amount, None)?;
    let entry = Entry {
        kind: ENTRY_KIND,
        poll: poll_account.key.to_bytes(),
        wallet: wallet.key.to_bytes(),
        commitment,
        amount,
        choice: UNREVEALED,
        revealed_offset: 0,
        claimed: false,
    };
    save_poll(poll_account, &poll)?;
    save(entry_account, &entry)
}

fn reveal(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    choice: u8,
    salt: &[u8; 32],
    require_wallet_signature: bool,
) -> ProgramResult {
    let mut iter = accounts.iter();
    let wallet = next_account_info(&mut iter)?;
    let poll_account = next_account_info(&mut iter)?;
    let entry_account = next_account_info(&mut iter)?;
    if require_wallet_signature {
        signer(wallet)?;
    }
    let mut poll = read_poll(program, poll_account)?;
    if poll.mode == vault_round::MODE {
        return Err(LongshotError::InvalidReveal.into());
    }
    let mut entry = read_entry(
        program,
        entry_account,
        poll_account.key,
        wallet.key,
        poll.mode,
    )?;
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

fn settle(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    let account = next_account_info(&mut accounts.iter())?;
    let mut poll = read_poll(program, account)?;
    let now = Clock::get()?.unix_timestamp;
    if poll.accepts_settlement() && poll.network_cost_enabled() && now < poll.reveal_deadline.saturating_add(60) {
        return Err(LongshotError::TooEarly.into());
    }
    poll.settle(now)?;
    save_poll(account, &poll)
}

fn claim(program: &Pubkey, accounts: &[AccountInfo<'_>]) -> ProgramResult {
    let mut iter = accounts.iter();
    let wallet = next_account_info(&mut iter)?;
    let poll_account = next_account_info(&mut iter)?;
    let entry_account = next_account_info(&mut iter)?;
    let destination = next_account_info(&mut iter)?;
    let vault = next_account_info(&mut iter)?;
    let mint = next_account_info(&mut iter)?;
    let token = next_account_info(&mut iter)?;
    signer(wallet)?;
    require_mint(mint, token)?;
    require_ata(destination, wallet.key)?;
    require_ata(vault, poll_account.key)?;
    let poll = read_poll(program, poll_account)?;
    if poll.mode == vault_round::MODE {
        return Err(LongshotError::Configuration.into());
    }
    let mut entry = read_entry(
        program,
        entry_account,
        poll_account.key,
        wallet.key,
        poll.mode,
    )?;
    if entry.claimed {
        return Err(LongshotError::AlreadyClaimed.into());
    }
    let payout = poll.payout(&entry)?;
    if payout > 0 {
        let seeds: &[&[u8]] = &[
            b"poll",
            &poll.creator,
            &poll.nonce.to_le_bytes(),
            &[poll.bump],
        ];
        transfer(
            vault,
            mint,
            destination,
            poll_account,
            token,
            payout,
            Some(seeds),
        )?;
    }
    entry.claimed = true;
    save(entry_account, &entry)
}

pub fn process_instruction(
    program: &Pubkey,
    accounts: &[AccountInfo<'_>],
    data: &[u8],
) -> ProgramResult {
    let (&tag, args) = data
        .split_first()
        .ok_or(ProgramError::InvalidInstructionData)?;
    match tag {
        // The managed wallet deployment starts series with a funded, signed publication.
        #[cfg(not(any(feature = "drand-settlement-mainnet", feature = "managed-wallet")))]
        0 => create(program, accounts, CreateArgs::decode(args)?),
        #[cfg(not(any(feature = "drand-settlement-mainnet", feature = "managed-wallet")))]
        1 if args.len() == 40 => {
            let amount = u64::from_le_bytes(args[..8].try_into().unwrap());
            deposit(program, accounts, amount, args[8..].try_into().unwrap())
        }
        // Tag 5 permits a relay to submit the same opening after the round closes.
        #[cfg(not(any(feature = "drand-settlement-mainnet", feature = "managed-wallet")))]
        2 | 5 if args.len() == 33 => reveal(
            program,
            accounts,
            args[0],
            args[1..].try_into().unwrap(),
            tag == 2,
        ),
        3 if args.is_empty() => settle(program, accounts),
        #[cfg(not(any(feature = "drand-settlement-mainnet", feature = "managed-wallet")))]
        4 if args.is_empty() => claim(program, accounts),
        #[cfg(not(feature = "direct-treasury"))]
        10 => vault::create(program, accounts, args),
        #[cfg(not(feature = "direct-treasury"))]
        11 => vault::withdraw(program, accounts, args),
        12 if args.is_empty() => release::mark_closed(program, accounts),
        #[cfg(not(feature = "managed-wallet"))]
        vault_round::FUND_TAG => vault_round::fund_from_vault(program, accounts, args),
        14 if args.is_empty() => vault_payout::claim(program, accounts),
        15 if args.is_empty() => vault_payout::initialize_fees(program, accounts),
        #[cfg(not(feature = "direct-treasury"))]
        16 => vault_recovery::configure_backup(program, accounts, args),
        #[cfg(not(feature = "direct-treasury"))]
        17 => vault_recovery::withdraw(program, accounts, args),
        18 => guardian::initialize(program, accounts, args),
        #[cfg(not(feature = "drand-verifier"))]
        19 => guardian::reveal(program, accounts, args),
        20 if args.is_empty() => vault_prune::prune(program, accounts),
        #[cfg(not(feature = "managed-wallet"))]
        21 => series::create(program, accounts, args),
        22 if args.len() == 8 => series::activate(
            program,
            accounts,
            u64::from_le_bytes(args.try_into().unwrap()),
        ),
        22 if args.len() == 9 && args[8] == 1 => series::activate_with_cost(
            program,
            accounts,
            u64::from_le_bytes(args[..8].try_into().unwrap()),
        ),
        23 => vault_close::compact(program, accounts, args),
        24 => vault_close::close_archived(program, accounts, args),
        vault_round::WALLET_FUND_TAG => vault_round::fund_from_wallet(program, accounts, args),
        #[cfg(not(feature = "managed-wallet"))]
        series::WALLET_CREATE_TAG => series::create_wallet(program, accounts, args),
        series::DEFERRED_CREATE_TAG => series::create_and_activate(program, accounts, args, false),
        series::DEFERRED_COST_CREATE_TAG => series::create_and_activate(program, accounts, args, true),
        vault_round::NETWORK_SETTLE_TAG => vault_round::settle_network_cost(program, accounts, args),
        #[cfg(feature = "direct-treasury")]
        31 if args.is_empty() => vault_payout::sweep(program, accounts),
        series::SETUP_PAYMENT_TAG => series::pay_setup(program, accounts, args),
        #[cfg(all(feature = "drand-proof-devnet", not(feature = "mainnet")))]
        64 => drand_timestamp::check(program, accounts, args),
        #[cfg(all(feature = "drand-settlement-devnet", not(feature = "mainnet")))]
        65 | 67 => drand_settlement::authorize(program, accounts, args, tag == 67),
        #[cfg(feature = "drand-verifier")]
        66 => drand_settlement::open(program, accounts, args),
        #[cfg(all(feature = "drand-scale-fixture", not(feature = "mainnet")))]
        68 => drand_finality::scale_fixture(accounts, args),
        #[cfg(all(feature = "drand-scale-fixture", not(feature = "mainnet")))]
        69 => epoch_stakes::scale_fixture(accounts, args),
        #[cfg(feature = "drand-prepared")]
        70 => epoch_voters::initialize(program, accounts, args),
        #[cfg(feature = "drand-prepared")]
        71 => epoch_voters::append(program, accounts, args),
        #[cfg(all(feature = "drand-scale-fixture", not(feature = "mainnet")))]
        72 => drand_finality::prepared_votes_fixture(program, accounts, args),
        #[cfg(feature = "drand-prepared")]
        73 => drand_settlement::authorize_prepared(program, accounts, args),
        #[cfg(feature = "drand-prepared")]
        75 => drand_ancestry::store(program, accounts, args),
        #[cfg(feature = "drand-prepared")]
        76 => drand_ancestry::reclaim(program, accounts, args),
        #[cfg(feature = "drand-prepared")]
        77 => drand_settlement::authorize_stored(program, accounts, args),
        #[cfg(feature = "drand-prepared")]
        78 => epoch_voters::reclaim(program, accounts, args),
        #[cfg(feature = "drand-prepared")]
        79 => drand_ancestry::append(program, accounts, args),
        _ => Err(ProgramError::InvalidInstructionData),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "drand-verifier")]
    #[test]
    fn drand_locked_round_rejects_new_stakes_and_refunds_without_the_certificate() {
        let mut poll = sample_poll(0);
        poll.mode = vault_round::MODE;
        poll.total = 3_000_000;
        poll.entry_count = 3;
        poll.status = drand_settlement::LOCKED;
        assert_eq!(poll.accept(999, 1_000_000), Err(LongshotError::NotOpen.into()));
        assert!(!poll.accepts_reveal());
        assert_eq!(poll.settle(1_599), Err(LongshotError::TooEarly.into()));
        poll.settle(1_600).unwrap();
        assert_eq!(poll.status, REFUNDED);
    }

    fn sample_poll(rule: u8) -> Poll {
        Poll {
            kind: POLL_KIND,
            creator: [1; 32],
            nonce: 7,
            bump: 255,
            rule,
            entry_amount: 0,
            mode: 0,
            target: 0,
            closes_at: 1000,
            reveal_deadline: 1600,
            status: OPEN,
            total: 0,
            entry_count: 0,
            reveal_count: 0,
            stakes: [0; 6],
            question: "Which option?".into(),
            options: vec!["A".into(), "B".into(), "C".into()],
        }
    }

    fn make_entry(poll: &Pubkey, amount: u64, wallet: [u8; 32], choice: u8) -> Entry {
        Entry {
            kind: ENTRY_KIND,
            poll: poll.to_bytes(),
            wallet,
            amount,
            commitment: commitment(poll, &wallet, choice, &[9; 32]),
            choice: UNREVEALED,
            revealed_offset: 0,
            claimed: false,
        }
    }

    #[cfg(feature = "verifiable-wallet-seal")]
    #[test]
    fn attested_seal_opens_once_in_the_reveal_window_for_a_valid_option() {
        let mut poll = sample_poll(0);
        poll.mode = vault_round::MODE;
        let mut entry = make_entry(&Pubkey::new_unique(), 1_000_000, [1; 32], 0);
        let digest = [17; 32];
        entry.commitment = digest;
        poll.accept(900, entry.amount).unwrap();
        poll.status = LOCKED;
        assert!(poll.reveal_attested_seal(999, &mut entry, 1, &digest).is_err());
        assert!(poll.reveal_attested_seal(1600, &mut entry, 1, &digest).is_err());
        assert!(poll.reveal_attested_seal(1000, &mut entry, 3, &digest).is_err());
        assert!(poll.reveal_attested_seal(1000, &mut entry, 1, &[18; 32]).is_err());
        assert_eq!(entry.choice, UNREVEALED);
        assert_eq!(poll.reveal_count, 0);
        poll.reveal_attested_seal(1000, &mut entry, 1, &digest).unwrap();
        assert_eq!(entry.choice, 1);
        assert_eq!(poll.reveal_count, 1);
        assert_eq!(poll.stakes[1], entry.amount);
        assert!(poll.reveal_attested_seal(1000, &mut entry, 1, &digest).is_err());
    }

    #[test]
    fn payout_requires_a_terminal_round() {
        let mut poll = sample_poll(0);
        poll.mode = vault_round::MODE;
        let entry = make_entry(&Pubkey::new_unique(), 1_000_000, [1; 32], 0);
        for status in [OPEN, LOCKED, u8::MAX] {
            poll.status = status;
            assert_eq!(poll.payout(&entry), Err(LongshotError::TooEarly.into()));
        }
        #[cfg(feature = "drand-verifier")]
        {
            poll.status = drand_settlement::AUTHORIZED;
            assert_eq!(poll.payout(&entry), Err(LongshotError::TooEarly.into()));
        }
    }

    #[test]
    fn paid_shares_conserve_tokens_across_arbitrary_claim_order() {
        let key = Pubkey::new_unique();
        let mut poll = sample_poll(1);
        let mut entries = [
            make_entry(&key, 2, [1; 32], 0),
            make_entry(&key, 3, [2; 32], 0),
            make_entry(&key, 7, [3; 32], 1),
            make_entry(&key, 4, [4; 32], 2),
        ];
        for entry in &entries {
            poll.accept(900, entry.amount).unwrap();
        }
        assert_eq!(poll.stakes, [0; 6]);
        for (entry, choice) in entries.iter_mut().zip([0, 0, 1, 2]) {
            poll.reveal(1000, &key, entry, choice, &[9; 32]).unwrap();
        }
        poll.settle(1000).unwrap();
        assert_eq!(poll.status, SETTLED);
        let payouts: Vec<_> = entries
            .iter()
            .map(|entry| poll.payout(entry).unwrap())
            .collect();
        assert_eq!(payouts, [2, 4, 5, 5]);
        assert_eq!(payouts.iter().sum::<u64>(), poll.total);
    }

    #[test]
    fn setup_is_paid_once_by_the_funded_pool_with_exact_payouts() {
        let key = Pubkey::new_unique();
        let mut poll = sample_poll(0);
        poll.mode = vault_round::MODE;
        poll.entry_amount = 10_000_000;
        let mut entries = [0, 1, 1, 1].map(|choice| make_entry(&key, poll.entry_amount, [0; 32], choice));
        for (i, entry) in entries.iter_mut().enumerate() {
            entry.wallet = [i as u8 + 1; 32];
            entry.commitment = commitment(&key, &entry.wallet, u8::from(i != 0), &[9; 32]);
            poll.accept(900, entry.amount).unwrap();
            if i != 2 {
                entry.mark_setup();
            }
        }
        poll.target = 300_000 << 2;
        for (entry, choice) in entries[..3].iter_mut().zip([0, 1, 1]) {
            poll.reveal(1000, &key, entry, choice, &[9; 32]).unwrap();
        }
        assert_eq!(poll.target & 3, 2);
        let mut incomplete = Poll::try_from_slice(&borsh::to_vec(&poll).unwrap()).unwrap();
        incomplete.settle(1600).unwrap();
        assert_eq!(incomplete.status, REFUNDED);
        let refunds = entries.each_ref().map(|entry| incomplete.payout(entry).unwrap());
        assert_eq!(refunds, [9_700_000, 9_700_000, 10_000_000, 9_700_000]);
        assert_eq!(refunds.iter().sum::<u64>() + 900_000, poll.total);

        poll.reveal(1000, &key, &mut entries[3], 1, &[9; 32]).unwrap();
        poll.settle(1000).unwrap();
        assert_eq!(poll.status, SETTLED);
        assert_eq!(poll.target & 3, 3);
        let payouts = entries.each_ref().map(|entry| poll.payout(entry).unwrap());
        assert_eq!(payouts, [39_100_000, 0, 0, 0]);
        assert_eq!(payouts.iter().sum::<u64>() + 900_000, poll.total);
    }

    #[test]
    fn network_cost_is_conserved_in_payouts_and_proportional_refunds() {
        let key = Pubkey::new_unique();
        let mut poll = sample_poll(0);
        poll.mode = vault_round::MODE;
        poll.target = vault_round::NETWORK_COST_ENABLED | (6001 << vault_round::NETWORK_COST_SHIFT);
        let mut entries = [
            make_entry(&key, 1_000_000, [1; 32], 0),
            make_entry(&key, 2_000_000, [2; 32], 1),
            make_entry(&key, 3_000_000, [3; 32], 1),
        ];
        for entry in &entries {
            poll.accept(900, entry.amount).unwrap();
        }
        for (entry, choice) in entries.iter_mut().zip([0, 1, 1]) {
            poll.reveal(1000, &key, entry, choice, &[9; 32]).unwrap();
        }
        poll.settle(1000).unwrap();
        assert_eq!(poll.payout_with_offset(&entries[0], 0), Ok(5_993_999));
        assert_eq!(poll.payout_with_offset(&entries[1], 1_000_000), Ok(0));
        assert_eq!(poll.payout_with_offset(&entries[2], 3_000_000), Ok(0));
        poll.status = REFUNDED;
        let refunds: Vec<_> = entries.iter().zip([0, 1_000_000, 3_000_000]).map(|(entry, offset)| {
            poll.payout_with_offset(entry, offset).unwrap()
        }).collect();
        assert_eq!(refunds, [999_000, 1_998_000, 2_996_999]);
        assert_eq!(refunds.iter().sum::<u64>() + poll.network_cost(), poll.total);
    }

    #[test]
    fn timed_round_refunds_after_reveal_deadline() {
        let key = Pubkey::new_unique();
        let mut poll = sample_poll(0);
        let mut alice = make_entry(&key, 400, [1; 32], 1);
        let bob = make_entry(&key, 100, [2; 32], 0);
        poll.accept(500, alice.amount).unwrap();
        poll.accept(500, bob.amount).unwrap();
        poll.reveal(1000, &key, &mut alice, 1, &[9; 32]).unwrap();
        assert_eq!(poll.settle(1599), Err(LongshotError::TooEarly.into()));
        poll.settle(1600).unwrap();
        assert_eq!(poll.status, REFUNDED);
        assert_eq!(poll.payout(&alice), Ok(400));
        assert_eq!(poll.payout(&bob), Ok(100));
    }

    #[test]
    fn vault_round_refunds_every_stake_when_any_reveal_is_missing() {
        let key = Pubkey::new_unique();
        let mut poll = sample_poll(0);
        poll.mode = vault_round::MODE;
        let mut entries = [
            make_entry(&key, 10_000_000, [1; 32], 0),
            make_entry(&key, 10_000_000, [2; 32], 0),
            make_entry(&key, 10_000_000, [3; 32], 1),
            make_entry(&key, 10_000_000, [4; 32], 2),
        ];
        for entry in &entries {
            poll.accept(900, entry.amount).unwrap();
        }
        for (entry, choice) in entries[..3].iter_mut().zip([0, 0, 1]) {
            poll.reveal(1_000, &key, entry, choice, &[9; 32]).unwrap();
        }
        assert_eq!(poll.settle(1_599), Err(LongshotError::TooEarly.into()));
        poll.settle(1_600).unwrap();
        assert_eq!(poll.status, REFUNDED);
        assert_eq!(
            entries.map(|entry| poll.payout(&entry).unwrap()),
            [10_000_000; 4]
        );
    }

    #[test]
    fn vault_draw_and_insufficient_verified_entries_refund() {
        let mut poll = sample_poll(1);
        poll.mode = vault_round::MODE;
        poll.total = 30_000_000;
        poll.entry_count = 3;
        poll.reveal_count = 2;
        poll.stakes = [10_000_000, 10_000_000, 0, 0, 0, 0];
        poll.settle(1_600).unwrap();
        assert_eq!(poll.status, REFUNDED);

        poll.status = OPEN;
        poll.reveal_count = 3;
        poll.stakes[2] = 10_000_000;
        poll.settle(1_000).unwrap();
        assert_eq!(poll.status, REFUNDED);
    }

    #[test]
    fn state_layout_matches_client() {
        let key = Pubkey::new_unique();
        let entry = make_entry(&key, 42_000_000, [1; 32], 1);
        let bytes = borsh::to_vec(&entry).unwrap();
        assert_eq!(bytes.len(), ENTRY_SPACE);
        assert_eq!(&bytes[97..105], &42_000_000_u64.to_le_bytes());
        assert_eq!(bytes[105], UNREVEALED);

        let mut poll = sample_poll(1);
        poll.question = "q".repeat(160);
        poll.options = (0..6)
            .map(|index| format!("{index}{}", "a".repeat(59)))
            .collect();
        let bytes = borsh::to_vec(&poll).unwrap();
        assert_eq!(u32::from_le_bytes(bytes[149..153].try_into().unwrap()), 160);
        assert_eq!(bytes.len(), 701);
        assert!(bytes.len() <= series::ROUND_META_OFFSET);
    }

    #[test]
    fn rejects_malformed_and_semantically_invalid_create_args() {
        let mut args = CreateArgs {
            nonce: 2,
            rule: 0,
            entry_amount: 100,
            mode: 1,
            target: 300,
            duration_seconds: 300,
            question: "  বাংলা প্রশ্ন  ".into(),
            options: vec!["One".into(), "Two".into()],
        };
        let mut encoded = borsh::to_vec(&args).unwrap();
        let decoded = CreateArgs::decode(&encoded).unwrap();
        assert_eq!(decoded.question, "বাংলা প্রশ্ন");
        encoded[30..34].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(
            matches!(CreateArgs::decode(&encoded), Err(e) if e == LongshotError::Configuration.into())
        );

        for duration_seconds in [120, 180, 420, 3_600] {
            args.duration_seconds = duration_seconds;
            assert!(CreateArgs::decode(&borsh::to_vec(&args).unwrap()).is_ok());
        }
        for duration_seconds in [60, 119, 150, 3_660] {
            args.duration_seconds = duration_seconds;
            assert!(CreateArgs::decode(&borsh::to_vec(&args).unwrap()).is_err());
        }
        args.duration_seconds = 300;

        args.target = 350;
        assert!(CreateArgs::decode(&borsh::to_vec(&args).unwrap()).is_err());
        args.target = 200;
        args.options[1] = " one ".into();
        assert!(CreateArgs::decode(&borsh::to_vec(&args).unwrap()).is_err());
    }
}
