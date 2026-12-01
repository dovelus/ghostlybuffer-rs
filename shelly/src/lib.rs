//! Shelly - AES payload emitter, based on HellShell by MalDev Academy.

use std::{fmt::Write, fs, io, path::Path};

use libaes::Cipher;
use rand::RngCore;

const AES_KEY_SIZE: usize = 32;
const AES_IV_SIZE: usize = 16;
const BYTES_PER_ROW: usize = 16;

const DECRYPT_FUNCTION: &str = r#"pub fn shellcode_decrypt(ciphertext: &[u8], key: &[u8], iv: &[u8]) -> Vec<u8> {
    let cipher = Cipher::new_256(key.try_into().expect("Key must be 32 bytes"));
    cipher.cbc_decrypt(iv, ciphertext)
}
"#;

#[derive(Debug, Clone)]
pub struct AesPayload {
    pub ciphertext: Vec<u8>,
    pub key: [u8; AES_KEY_SIZE],
    pub iv: [u8; AES_IV_SIZE],
}

impl AesPayload {
    pub fn new(plaintext: &[u8]) -> Self {
        let mut rng = rand::rng();
        let mut key = [0u8; AES_KEY_SIZE];
        let mut iv = [0u8; AES_IV_SIZE];
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut iv);

        let ciphertext = Cipher::new_256(&key).cbc_encrypt(&iv, plaintext);
        Self { ciphertext, key, iv }
    }

    pub fn to_source(&self, comment: Option<&str>) -> String {
        let mut output = String::new();
        writeln!(output, "use libaes::Cipher;").unwrap();
        writeln!(output).unwrap();

        if let Some(comment) = comment.map(str::trim).filter(|comment| !comment.is_empty()) {
            for line in comment.lines().map(str::trim_end) {
                if line.is_empty() {
                    writeln!(output, "//").unwrap();
                } else {
                    writeln!(output, "// {line}").unwrap();
                }
            }
            writeln!(output).unwrap();
        }

        writeln!(output, "// Generate with HellShell by MALDEV ACCADEMY").unwrap();
        write!(output, "{}", hex_array("AES_CIPHERTEXT", &self.ciphertext)).unwrap();
        writeln!(output).unwrap();
        write!(output, "{}", hex_array("AES_KEY", &self.key)).unwrap();
        writeln!(output).unwrap();
        write!(output, "{}", hex_array("AES_IV", &self.iv)).unwrap();
        writeln!(output).unwrap();
        output.push_str(DECRYPT_FUNCTION);
        output
    }

    pub fn write_to(&self, path: impl AsRef<Path>, comment: Option<&str>) -> io::Result<()> {
        fs::write(path, self.to_source(comment))
    }
}

fn hex_array(name: &str, data: &[u8]) -> String {
    let mut output = String::new();
    writeln!(output, "pub const {}: [u8; {}] = [", name, data.len()).unwrap();
    for (i, byte) in data.iter().enumerate() {
        if i % BYTES_PER_ROW == 0 {
            output.push_str(if i == 0 { "    " } else { "\n    " });
        }
        // Rows end with a bare comma, so there is no trailing whitespace.
        let last_in_row = (i + 1) % BYTES_PER_ROW == 0 || i + 1 == data.len();
        let separator = if last_in_row { "," } else { ", " };
        write!(output, "0x{byte:02x}{separator}").unwrap();
    }
    writeln!(output, "\n];").unwrap();
    output
}
