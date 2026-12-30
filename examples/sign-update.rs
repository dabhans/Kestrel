//! Signs a release, for the person who publishes it (see installer/release.ps1).
//!
//!     cargo run --example sign-update -- new-key <key file>
//!     cargo run --example sign-update -- sign <key file> <version> <setup file> <output file>

#[path = "../src/update_file.rs"]
mod update_file;

use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::io::Write;
use update_file::{Contents, PURPOSE, Version, setup_name};
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["new-key", file] => {
            let mut secret = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *secret).map_err(|e| e.to_string())?;
            // Never over a key that is in use.
            let mut out = std::fs::OpenOptions::new().write(true).create_new(true).open(file)?;
            out.write_all(Zeroizing::new(BASE64.encode(&*secret)).as_bytes())?;
            println!("{}", HEXLOWER.encode(SigningKey::from_bytes(&secret).verifying_key().as_bytes()));
        }
        ["sign", key, version, setup, out] => {
            let text = Zeroizing::new(std::fs::read_to_string(key)?);
            let secret = Zeroizing::new(BASE64.decode(text.trim().as_bytes())?);
            let key = SigningKey::from_bytes(&<[u8; 32]>::try_from(&secret[..])?);
            let public = HEXLOWER.encode(key.verifying_key().as_bytes());
            if !include_str!("../src/update.rs").contains(&public) {
                return Err("Kestrel does not accept this key: it is not the one in src/update.rs".into());
            }
            let v = Version::parse(version).ok_or("The version has to look like 1.2.3")?;
            if !std::path::Path::new(setup).ends_with(setup_name(v)) {
                return Err(format!("The setup file has to be called {}", setup_name(v)).into());
            }
            let data = std::fs::read(setup)?;
            let contents = Contents { version: v.to_string(), size: data.len() as u64, sha256: HEXLOWER.encode(&Sha256::digest(&data)) };
            let contents = serde_json::to_string(&contents)? + "\n";
            let signature = key.sign(&[PURPOSE, contents.as_bytes()].concat());
            let text = format!("{}\n{contents}", BASE64.encode(&signature.to_bytes()));
            update_file::read(&text, &public).ok_or("The signed file cannot be read back")?;
            std::fs::write(out, text)?;
        }
        _ => return Err("Use: new-key <key file>, or sign <key file> <version> <setup file> <output file>".into()),
    }
    Ok(())
}
