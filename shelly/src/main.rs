use std::{env, fs, process::ExitCode};

use shelly::AesPayload;

fn print_help(program: &str) {
    println!(
        "[!] Usage: {} <Input Payload FileName> [Output .rs FileName]\n\
         [i] Encrypts the payload with AES-256-CBC using a random key and IV\n\
         [i] Writes the Rust module to the output file if given, otherwise prints it to stdout",
        program
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if !(2..=3).contains(&args.len()) {
        print_help(&args[0]);
        return ExitCode::FAILURE;
    }

    let payload = match fs::read(&args[1]) {
        Ok(payload) => payload,
        Err(err) => {
            eprintln!("[!] Failed to read payload file \"{}\": {}", args[1], err);
            return ExitCode::FAILURE;
        }
    };

    let encrypted = AesPayload::new(&payload);
    match args.get(2).map(String::as_str) {
        Some(path) => {
            if let Err(err) = encrypted.write_to(path, None) {
                eprintln!("[!] Failed to write \"{}\": {}", path, err);
                return ExitCode::FAILURE;
            }
        }
        None => print!("{}", encrypted.to_source(None)),
    }
    ExitCode::SUCCESS
}
