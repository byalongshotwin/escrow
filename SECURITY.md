# Security

## Reporting a vulnerability

Email **support@byalongshot.win** with "Security" in the subject line. Please include:

- what you found and where (the program address, file or instruction),
- steps to reproduce it, ideally as a devnet transaction or a test,
- what an attacker could do with it.

Please report privately and give us time to respond before sharing details publicly. Don't use a vulnerability on mainnet beyond what is needed to show it exists, and never move or lock other people's funds.

We aim to reply within 72 hours.

## Scope

- The mainnet escrow program [GWJvtHvYXYq8RMFd1v2WYQM4TARhrLF47h5gC6SvCrAj](https://solscan.io/account/GWJvtHvYXYq8RMFd1v2WYQM4TARhrLF47h5gC6SvCrAj), built from this repository at commit `bfc61be023d4c93a5a2f21bfbae56c0ea7648054`.
- The web app at [byalongshot.win](https://byalongshot.win). Report issues there the same way.

## About this program

- **Immutable.** The upgrade authority was removed after deployment, so nobody, including us, can change the deployed code. If a fix is ever needed, it will ship as a new program. We'll announce it first, publish the code, and explain why.
- **Verified.** OtterSec rebuilt this source and confirmed it matches the program on mainnet. See the [verification status](https://verify.osec.io/status/GWJvtHvYXYq8RMFd1v2WYQM4TARhrLF47h5gC6SvCrAj).
- **Reproducible.** The [README](README.md) lists the exact toolchain and build command, and the expected SHA-256 of the build.

## Safe harbor

We won't take legal action against good-faith security research that follows this policy, avoids harm to players and their funds, and doesn't access other people's data.

We don't run a paid bug bounty at this time.
