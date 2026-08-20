use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use aes::cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;

use crate::core::AptirError;
use crate::sha256::sha256_hex;

type Aes256Ctr = Ctr128BE<aes::Aes256>;

const IV_LEN: usize = 16;
const KEY_LEN: usize = 32;

fn derive_key(password: &str) -> [u8; KEY_LEN] {
    let hash = sha256_hex(password.as_bytes());
    let mut key = [0u8; KEY_LEN];
    for (i, byte) in hash.as_bytes().chunks(2).enumerate().take(KEY_LEN) {
        key[i] = u8::from_str_radix(std::str::from_utf8(byte).unwrap_or("00"), 16).unwrap_or(0);
    }
    key
}

fn generate_iv() -> [u8; IV_LEN] {
    let mut iv = [0u8; IV_LEN];
    rand::fill(&mut iv);
    iv
}

pub fn encrypt_file(input_path: &Path, output_path: &Path, password: &str) -> Result<(), AptirError> {
    let mut input = File::open(input_path)?;
    let mut plaintext = Vec::new();
    input.read_to_end(&mut plaintext)?;

    let key = derive_key(password);
    let iv = generate_iv();

    let mut cipher = Aes256Ctr::new_from_slices(&key, &iv)
        .map_err(|e| AptirError::Crypto(format!("cipher init failed: {e:?}")))?;
    let mut ciphertext = plaintext;
    cipher.apply_keystream(&mut ciphertext);

    let mut output = File::create(output_path)?;
    output.write_all(&iv)?;
    output.write_all(&ciphertext)?;
    Ok(())
}

pub fn decrypt_bytes(data: &[u8], password: &str) -> Result<Vec<u8>, AptirError> {
    if data.len() < IV_LEN {
        return Err(AptirError::Crypto("encrypted file too short".to_string()));
    }
    let (iv, ciphertext) = data.split_at(IV_LEN);
    let key = derive_key(password);
    let mut cipher = Aes256Ctr::new_from_slices(&key, iv)
        .map_err(|e| AptirError::Crypto(format!("cipher init failed: {e:?}")))?;
    let mut plaintext = ciphertext.to_vec();
    cipher.apply_keystream(&mut plaintext);
    Ok(plaintext)
}

#[allow(dead_code)]
pub fn decrypt_file(input_path: &Path, output_path: &Path, password: &str) -> Result<(), AptirError> {
    let mut input = File::open(input_path)?;
    let mut data = Vec::new();
    input.read_to_end(&mut data)?;
    let plaintext = decrypt_bytes(&data, password)?;
    fs::write(output_path, &plaintext)?;
    Ok(())
}

#[allow(dead_code)]
pub fn hash_file(path: &Path) -> Result<String, AptirError> {
    let mut file = File::open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(sha256_hex(&bytes))
}
