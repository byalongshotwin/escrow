use std::{
    env,
    io::{self, Write},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1).peekable();
    let compact = args.next_if(|arg| arg == "--compact").is_some();
    let votes: Vec<_> = args.collect();
    if votes.is_empty() || votes.len() > 2 {
        return Err("supply the hex notarization vote and optional finalization vote".into());
    }
    let mut stdout = io::stdout().lock();
    for (index, vote) in votes.iter().enumerate() {
        if !vote.is_ascii() || vote.len() != if index == 0 { 86 } else { 22 } {
            return Err("invalid Alpenglow vote length".into());
        }
        let bytes: Vec<u8> = (0..vote.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&vote[i..i + 2], 16))
            .collect::<Result<_, _>>()?;
        let witness = if compact {
            bls381_hash::witness::g2::generate(&bytes)
        } else {
            bls381_hash::witness::g2::generate_fat(&bytes)
        };
        stdout.write_all(&witness)?;
    }
    Ok(())
}
