use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::Deserialize;
use solana_instructions_sysvar::{load_current_index_checked, load_instruction_at_checked};
use solana_program::{
    account_info::AccountInfo,
    entrypoint::ProgramResult,
    hash::hash,
    instruction::{get_stack_height, Instruction, TRANSACTION_LEVEL_STACK_HEIGHT},
    program_error::ProgramError,
    pubkey::Pubkey,
};

const SECP256R1: Pubkey = solana_program::pubkey!("Secp256r1SigVerify1111111111111111111111111");
const AUTHENTICATOR_DATA_LEN: usize = 37;
const HASH_LEN: usize = 32;
const KEY_OFFSET: usize = 16;
const SIGNATURE_OFFSET: usize = KEY_OFFSET + 33;
const MESSAGE_OFFSET: usize = SIGNATURE_OFFSET + 64;
const MESSAGE_LEN: usize = AUTHENTICATOR_DATA_LEN + HASH_LEN;
const MAX_CLIENT_DATA_JSON: usize = 512;
const REQUIRED_FLAGS: u8 = 0x01 | 0x04;
const BACKUP_ELIGIBLE: u8 = 0x08;
const BACKED_UP: u8 = 0x10;
const INVALID_ASSERTION: ProgramError = ProgramError::InvalidInstructionData;

// Solana's canonical layout references only this precompile instruction. Its
// fields are signature offset, key offset, and message offset and size, with a
// u16::MAX instruction index for each offset.
const PRECOMPILE_HEADER: [u8; KEY_OFFSET] = [
    1, 0, 49, 0, 255, 255, 16, 0, 255, 255, 113, 0, 69, 0, 255, 255,
];

#[derive(Deserialize)]
struct ClientData<'a> {
    #[serde(rename = "type")]
    ceremony: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
    #[serde(rename = "topOrigin", default, deserialize_with = "reject_top_origin")]
    _top_origin: (),
}

fn reject_top_origin<'de, D: serde::Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(serde::de::Error::custom("Cross-origin passkey context"))
}

fn verify_client_data(
    bytes: &[u8],
    origin_hash: &[u8; HASH_LEN],
    challenge: &[u8; HASH_LEN],
) -> ProgramResult {
    if bytes.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(INVALID_ASSERTION);
    }
    let client: ClientData<'_> = serde_json::from_slice(bytes).map_err(|_| INVALID_ASSERTION)?;
    let mut encoded = [0; 43];
    let size = URL_SAFE_NO_PAD
        .encode_slice(challenge, &mut encoded)
        .map_err(|_| INVALID_ASSERTION)?;
    if client.ceremony != "webauthn.get"
        || client.cross_origin
        || client.origin.is_empty()
        || client.origin == "null"
        || hash(client.origin.as_bytes()).to_bytes() != *origin_hash
        || client.challenge.as_bytes() != &encoded[..size]
    {
        return Err(INVALID_ASSERTION);
    }
    Ok(())
}

fn verify_precompile(
    instruction: &Instruction,
    key: &[u8; 33],
    rp_id_hash: &[u8; HASH_LEN],
    client_data_json: &[u8],
) -> ProgramResult {
    let data = &instruction.data;
    if instruction.program_id != SECP256R1
        || !instruction.accounts.is_empty()
        || data.len() != MESSAGE_OFFSET + MESSAGE_LEN
        || data[..KEY_OFFSET] != PRECOMPILE_HEADER
        || data[KEY_OFFSET..SIGNATURE_OFFSET] != *key
    {
        return Err(INVALID_ASSERTION);
    }
    let (authenticator_data, client_hash) = data[MESSAGE_OFFSET..].split_at(AUTHENTICATOR_DATA_LEN);
    let flags = authenticator_data[HASH_LEN];
    if authenticator_data[..HASH_LEN] != *rp_id_hash
        || flags & REQUIRED_FLAGS != REQUIRED_FLAGS
        || flags & !(REQUIRED_FLAGS | BACKUP_ELIGIBLE | BACKED_UP) != 0
        || flags & BACKED_UP != 0 && flags & BACKUP_ELIGIBLE == 0
        || client_hash != hash(client_data_json).to_bytes()
    {
        return Err(INVALID_ASSERTION);
    }
    Ok(())
}

// The runtime verifies the preceding P-256 signature. The vault binds its
// typed action and monotonic nonce to the challenge supplied here.
pub(crate) fn verify_passkey(
    program_id: &Pubkey,
    instructions: &AccountInfo<'_>,
    key: &[u8; 33],
    rp_id_hash: &[u8; HASH_LEN],
    origin_hash: &[u8; HASH_LEN],
    challenge: &[u8; HASH_LEN],
    client_data_json: &[u8],
) -> ProgramResult {
    if client_data_json.len() > MAX_CLIENT_DATA_JSON
        || get_stack_height() > TRANSACTION_LEVEL_STACK_HEIGHT
        || instructions.data_len() < 2
    {
        return Err(INVALID_ASSERTION);
    }
    let current_index = usize::from(load_current_index_checked(instructions)?);
    let previous_index = current_index.checked_sub(1).ok_or(INVALID_ASSERTION)?;
    let current = load_instruction_at_checked(current_index, instructions)?;
    if current.program_id != *program_id {
        return Err(INVALID_ASSERTION);
    }
    let previous = load_instruction_at_checked(previous_index, instructions)?;
    verify_precompile(&previous, key, rp_id_hash, client_data_json)?;
    verify_client_data(client_data_json, origin_hash, challenge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use solana_instructions_sysvar::{
        construct_instructions_data, store_current_index_checked, ID,
    };
    #[allow(deprecated)]
    use solana_program::sysvar::instructions::BorrowedInstruction;

    const KEY: [u8; 33] = [2; 33];
    const CHALLENGE: [u8; HASH_LEN] = [13; HASH_LEN];
    const ORIGIN: &str = "https://longshot.example";

    fn rp_id_hash() -> [u8; HASH_LEN] {
        hash(b"longshot.example").to_bytes()
    }

    fn client_json(extra: &str) -> String {
        format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}"{extra}}}"#,
            URL_SAFE_NO_PAD.encode(CHALLENGE)
        )
    }

    fn precompile(client_json: &str, flags: u8) -> Instruction {
        let mut data = vec![1, 0];
        for offset in [49, u16::MAX, 16, u16::MAX, 113, 69, u16::MAX] {
            data.extend(offset.to_le_bytes());
        }
        data.extend(KEY);
        // The tests below check binding to the runtime-verified instruction;
        // the integration tests exercise real P-256 verification.
        data.extend([0; 64]);
        data.extend(rp_id_hash());
        data.push(flags);
        data.extend([0; 4]);
        data.extend(hash(client_json.as_bytes()).to_bytes());
        Instruction {
            program_id: SECP256R1,
            accounts: vec![],
            data,
        }
    }

    fn verify(
        previous: &Instruction,
        client_json: &str,
        challenge: &[u8; HASH_LEN],
    ) -> ProgramResult {
        let program = Pubkey::new_unique();
        let values = [
            BorrowedInstruction {
                program_id: &previous.program_id,
                accounts: vec![],
                data: &previous.data,
            },
            BorrowedInstruction {
                program_id: &program,
                accounts: vec![],
                data: &[11],
            },
        ];
        verify_at(&program, &values, 1, client_json, challenge)
    }

    #[allow(deprecated)]
    fn verify_at(
        program: &Pubkey,
        values: &[BorrowedInstruction<'_>],
        index: u16,
        client_json: &str,
        challenge: &[u8; HASH_LEN],
    ) -> ProgramResult {
        let mut data = construct_instructions_data(values);
        store_current_index_checked(&mut data, index).unwrap();
        let mut lamports = 0;
        let sysvar = AccountInfo::new(&ID, false, false, &mut lamports, &mut data, &ID, false, 0);
        verify_passkey(
            program,
            &sysvar,
            &KEY,
            &rp_id_hash(),
            &hash(ORIGIN.as_bytes()).to_bytes(),
            challenge,
            client_json.as_bytes(),
        )
    }

    #[test]
    fn accepts_user_verified_assertions_and_synced_passkeys() {
        let client = client_json(r#", "crossOrigin":false,"extraData":{"version":1}"#);
        for flags in [REQUIRED_FLAGS, REQUIRED_FLAGS | BACKUP_ELIGIBLE | BACKED_UP] {
            assert_eq!(
                verify(&precompile(&client, flags), &client, &CHALLENGE),
                Ok(())
            );
        }
        let legacy = client_json("");
        assert_eq!(
            verify(&precompile(&legacy, REQUIRED_FLAGS), &legacy, &CHALLENGE),
            Ok(())
        );
    }

    #[test]
    fn rejects_other_ceremonies_origins_challenges_and_cross_origin_data() {
        let client = client_json("");
        for wrong in [
            client.replace("webauthn.get", "webauthn.create"),
            client.replace(ORIGIN, "https://other.example"),
            client.replace(
                &URL_SAFE_NO_PAD.encode(CHALLENGE),
                &URL_SAFE_NO_PAD.encode([14; 32]),
            ),
            client.replace(
                &URL_SAFE_NO_PAD.encode(CHALLENGE),
                &(URL_SAFE_NO_PAD.encode(CHALLENGE) + "="),
            ),
            client_json(r#","crossOrigin":true"#),
            client_json(r#","crossOrigin":null"#),
            client_json(r#","topOrigin":"https://other.example""#),
            client_json(r#","topOrigin":null"#),
            client_json(r#","challenge":"duplicate""#),
            client.clone() + ",{}",
            client.clone() + &" ".repeat(MAX_CLIENT_DATA_JSON),
        ] {
            assert!(
                verify(&precompile(&wrong, REQUIRED_FLAGS), &wrong, &CHALLENGE).is_err(),
                "{wrong}"
            );
        }
        assert!(verify(&precompile(&client, REQUIRED_FLAGS), &client, &[0; 32]).is_err());
    }

    #[test]
    fn rejects_wrong_rp_flags_key_offsets_and_client_data_hash() {
        let client = client_json("");
        for flags in [
            0x01,
            0x04,
            REQUIRED_FLAGS | BACKED_UP,
            REQUIRED_FLAGS | 0x40,
            REQUIRED_FLAGS | 0x80,
        ] {
            assert!(verify(&precompile(&client, flags), &client, &CHALLENGE).is_err());
        }
        for offset in [
            0,
            1,
            2,
            4,
            6,
            8,
            10,
            12,
            14,
            KEY_OFFSET,
            MESSAGE_OFFSET,
            MESSAGE_OFFSET + AUTHENTICATOR_DATA_LEN,
        ] {
            let mut incorrect = precompile(&client, REQUIRED_FLAGS);
            incorrect.data[offset] ^= 1;
            assert!(verify(&incorrect, &client, &CHALLENGE).is_err());
        }
        let mut incorrect = precompile(&client, REQUIRED_FLAGS);
        incorrect.program_id = Pubkey::new_unique();
        assert!(verify(&incorrect, &client, &CHALLENGE).is_err());
        assert!(verify(
            &precompile(&client, REQUIRED_FLAGS),
            &(client + " "),
            &CHALLENGE
        )
        .is_err());
    }

    #[test]
    fn requires_adjacent_precompile_for_the_current_program() {
        let client = client_json("");
        let precompile = precompile(&client, REQUIRED_FLAGS);
        let program = Pubkey::new_unique();
        let unrelated = Pubkey::new_unique();
        let values = [
            BorrowedInstruction {
                program_id: &precompile.program_id,
                accounts: vec![],
                data: &precompile.data,
            },
            BorrowedInstruction {
                program_id: &unrelated,
                accounts: vec![],
                data: &[0],
            },
            BorrowedInstruction {
                program_id: &program,
                accounts: vec![],
                data: &[11],
            },
        ];
        assert!(verify_at(&program, &values, 2, &client, &CHALLENGE).is_err());
        assert!(verify_at(&program, &values, 1, &client, &CHALLENGE).is_err());
        assert!(verify_at(&precompile.program_id, &values, 0, &client, &CHALLENGE).is_err());
    }
}
