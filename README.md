# coyim-decryptor

Decrypts [CoyIM](https://coy.im/) encrypted configuration files (`.enc`) given a password.

## Usage

```
coyim-decryptor <enc-file> [-o <output-file>]
```

The password is prompted interactively (input is hidden).

**Decrypt to stdout:**
```
coyim-decryptor ~/.config/coyim/accounts.json.enc
```

**Decrypt to a file:**
```
coyim-decryptor ~/.config/coyim/accounts.json.enc -o accounts.json
```

## Building

**Prerequisites:** Rust toolchain via [rustup](https://rustup.rs/).

**Native (dynamically linked):**
```
cargo build --release
# binary: target/release/coyim-decryptor
```

**Static x86-64:**
```
rustup target add x86_64-unknown-linux-musl
cargo build --release --target x86_64-unknown-linux-musl
# binary: target/x86_64-unknown-linux-musl/release/coyim-decryptor
```

**Static arm64:**
```
rustup target add aarch64-unknown-linux-musl
# requires an aarch64 cross-compiler, e.g.: sudo dnf install gcc-aarch64-linux-gnu
cargo build --release --target aarch64-unknown-linux-musl
# binary: target/aarch64-unknown-linux-musl/release/coyim-decryptor
```

The aarch64 linker is pre-configured in `.cargo/config.toml`.

## Encryption scheme

CoyIM encrypts its configuration with AES-256-GCM, deriving the key from the password using scrypt. The `.enc` file is a JSON envelope:

```json
{
  "Params": {
    "Nonce": "<hex, 12 bytes>",
    "Salt":  "<hex, 16 bytes>",
    "N": 262144,
    "R": 8,
    "P": 1
  },
  "Data": "<hex, AES-256-GCM ciphertext + 16-byte tag>"
}
```

Key derivation: `scrypt(password, salt, N, R, P)` → 48 bytes, split into a 32-byte AES key and a 16-byte value used as GCM additional authenticated data (AAD). Source: [`coyim/config/encrypted_config.go`](coyim/config/encrypted_config.go).

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Wrong password, malformed file, or I/O error |
