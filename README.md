# by a longshot escrow

Source and pinned dependencies for the immutable Solana mainnet escrow at [GWJvtHvYXYq8RMFd1v2WYQM4TARhrLF47h5gC6SvCrAj](https://explorer.solana.com/address/GWJvtHvYXYq8RMFd1v2WYQM4TARhrLF47h5gC6SvCrAj).

## Reproduce the mainnet build

Build on Ubuntu 24.04 (x86-64) with Rust 1.94.1, cargo-build-sbf 4.4.0, and Solana platform-tools v1.56. Run this from the `solana` directory.

```sh
cargo build-sbf --tools-version v1.56 --arch v3 --sbf-out-dir target/ci/verifiable-wallet-mainnet -- --locked --features mainnet,verifiable-wallet-seal
```

The expected SHA-256 of `target/ci/verifiable-wallet-mainnet/longshot.so` is `791d2836d5d0a4d7609c7f52e5e5c37f7080c02d1a63bcbfeb06e86647d66a13`.
