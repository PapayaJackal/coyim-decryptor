use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use clap::Parser;
use scrypt::{scrypt, Params as ScryptParams};
use serde::Deserialize;
use std::{fmt, fs, io::Write, path::PathBuf, process};

#[derive(Parser)]
#[command(name = "coyim-decryptor", about = "Decrypt a CoyIM .enc configuration file")]
struct Cli {
    /// Path to the .enc file (e.g. accounts.json.enc)
    enc_file: PathBuf,

    /// Write decrypted output to this file instead of stdout
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EncryptionParameters {
    nonce: String,
    salt: String,
    n: u32,
    r: u32,
    p: u32,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct EncryptedData {
    params: EncryptionParameters,
    data: String,
}

#[derive(Debug)]
enum DecryptError {
    Json(serde_json::Error),
    Hex(hex::FromHexError),
    BadNonceLen(usize),
    BadSaltLen(usize),
    NonPowerOfTwo(u32),
    ScryptParams(scrypt::errors::InvalidParams),
    ScryptOutput(scrypt::errors::InvalidOutputLen),
    WrongPassword,
}

impl fmt::Display for DecryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecryptError::Json(e) => write!(f, "malformed .enc file: {e}"),
            DecryptError::Hex(e) => write!(f, "invalid hex encoding: {e}"),
            DecryptError::BadNonceLen(n) => write!(f, "nonce must be 12 bytes, got {n}"),
            DecryptError::BadSaltLen(n) => write!(f, "salt must be 16 bytes, got {n}"),
            DecryptError::NonPowerOfTwo(n) => write!(f, "scrypt N={n} is not a power of two"),
            DecryptError::ScryptParams(e) => write!(f, "invalid scrypt parameters: {e}"),
            DecryptError::ScryptOutput(e) => write!(f, "scrypt output error: {e}"),
            DecryptError::WrongPassword => write!(f, "wrong password or corrupted file"),
        }
    }
}

const AES_KEY_LEN: usize = 32;
const MAC_KEY_LEN: usize = 16;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

fn decode_hex_fixed<const N: usize>(
    s: &str,
    bad_len: fn(usize) -> DecryptError,
) -> Result<[u8; N], DecryptError> {
    let bytes = hex::decode(s).map_err(DecryptError::Hex)?;
    bytes.try_into().map_err(|v: Vec<u8>| bad_len(v.len()))
}

fn derive_keys(
    password: &str,
    params: &EncryptionParameters,
) -> Result<([u8; AES_KEY_LEN], [u8; MAC_KEY_LEN]), DecryptError> {
    let salt: [u8; SALT_LEN] = decode_hex_fixed(&params.salt, DecryptError::BadSaltLen)?;

    if !params.n.is_power_of_two() {
        return Err(DecryptError::NonPowerOfTwo(params.n));
    }
    let log_n = params.n.trailing_zeros() as u8;

    let scrypt_params =
        ScryptParams::new(log_n, params.r, params.p, AES_KEY_LEN + MAC_KEY_LEN)
            .map_err(DecryptError::ScryptParams)?;

    let mut key_material = [0u8; AES_KEY_LEN + MAC_KEY_LEN];
    scrypt(password.as_bytes(), &salt, &scrypt_params, &mut key_material)
        .map_err(DecryptError::ScryptOutput)?;

    let aes_key: [u8; AES_KEY_LEN] = key_material[..AES_KEY_LEN].try_into().unwrap();
    let mac_key: [u8; MAC_KEY_LEN] = key_material[AES_KEY_LEN..].try_into().unwrap();
    Ok((aes_key, mac_key))
}

fn decrypt(enc: &EncryptedData, password: &str) -> Result<Vec<u8>, DecryptError> {
    let (aes_key, mac_key) = derive_keys(password, &enc.params)?;
    let nonce_bytes: [u8; NONCE_LEN] = decode_hex_fixed(&enc.params.nonce, DecryptError::BadNonceLen)?;
    let ciphertext = hex::decode(&enc.data).map_err(DecryptError::Hex)?;

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key));
    let nonce = Nonce::from_slice(&nonce_bytes);

    cipher
        .decrypt(nonce, Payload { msg: &ciphertext, aad: &mac_key })
        .map_err(|_| DecryptError::WrongPassword)
}

fn die(msg: impl fmt::Display) -> ! {
    eprintln!("error: {msg}");
    process::exit(1);
}

fn main() {
    let cli = Cli::parse();

    let raw = fs::read(&cli.enc_file)
        .unwrap_or_else(|e| die(format!("cannot read '{}': {e}", cli.enc_file.display())));

    let enc: EncryptedData = serde_json::from_slice(&raw)
        .map_err(DecryptError::Json)
        .unwrap_or_else(|e| die(e));

    let password = rpassword::prompt_password("Password: ")
        .unwrap_or_else(|e| die(format!("could not read password: {e}")));

    let plaintext = decrypt(&enc, &password).unwrap_or_else(|e| die(e));

    match cli.output {
        Some(ref path) => fs::write(path, &plaintext)
            .unwrap_or_else(|e| die(format!("cannot write '{}': {e}", path.display()))),
        None => {
            let _ = std::io::stdout().write_all(&plaintext);
        }
    }
}
