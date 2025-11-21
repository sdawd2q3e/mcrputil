//! Minecraft Resource Pack Utility
//!
//! A command-line tool for encrypting and decrypting Minecraft resource packs.
//!
//! # Usage
//!
//! ```bash
//! # Encrypt a resource pack
//! mcrputil encrypt <input> <output> [--key <key>] [--exclude <pattern>]
//!
//! # Decrypt a resource pack
//! mcrputil decrypt <input> <output> --key <key>
//! ```

use clap::Parser;
use std::path::Path;
use std::process;

mod content;
mod crypto;
mod error;
mod file_ops;
mod manifest;
mod operations;

use error::McrpError;

/// Command-line interface for mcrputil
#[derive(Parser)]
#[clap(
    name = "mcrputil",
    version,
    about = "Minecraft Resource Pack Util for encrypting and decrypting resource packs"
)]
enum McrpCommand {
    /// Encrypts the directory with a given or auto-generated key
    Encrypt {
        /// Input directory containing the resource pack
        input: String,

        /// Output directory where encrypted pack will be written
        output: String,

        /// Key used for encryption (32 characters). If not provided, a random key will be generated
        #[clap(short, long)]
        key: Option<String>,

        /// Specifies file patterns which should not be encrypted (supports wildcards)
        #[clap(short, long)]
        exclude: Vec<String>,
    },

    /// Decrypts the directory with a given key
    Decrypt {
        /// Input directory containing the encrypted resource pack
        input: String,

        /// Output directory where decrypted pack will be written
        output: String,

        /// Key used for decryption (32 characters, required)
        #[clap(short, long)]
        key: String,
    },
}

fn main() {
    if let Err(e) = run() {
        eprintln!("Error: {}", e);
        process::exit(1);
    }
}

/// Main application logic with proper error handling
fn run() -> Result<(), McrpError> {
    match McrpCommand::parse() {
        McrpCommand::Encrypt {
            input,
            output,
            key,
            exclude,
        } => {
            let input_path = Path::new(&input);
            let output_path = Path::new(&output);

            // Validate input directory exists
            if !input_path.exists() {
                return Err(McrpError::PathError(format!(
                    "Input directory does not exist: {}",
                    input
                )));
            }

            if !input_path.is_dir() {
                return Err(McrpError::PathError(format!(
                    "Input path is not a directory: {}",
                    input
                )));
            }

            // Convert key to bytes if provided
            let key_bytes = key.as_ref().map(|k| k.as_bytes());

            // Perform encryption
            operations::encrypt(input_path, output_path, key_bytes, exclude)?;
            Ok(())
        }

        McrpCommand::Decrypt { input, output, key } => {
            let input_path = Path::new(&input);
            let output_path = Path::new(&output);

            // Validate input directory exists
            if !input_path.exists() {
                return Err(McrpError::PathError(format!(
                    "Input directory does not exist: {}",
                    input
                )));
            }

            if !input_path.is_dir() {
                return Err(McrpError::PathError(format!(
                    "Input path is not a directory: {}",
                    input
                )));
            }

            let key_bytes = key.as_bytes();

            // Perform decryption
            operations::decrypt(input_path, output_path, key_bytes)?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parsing() {
        // Test encrypt command parsing
        let args = vec!["mcrputil", "encrypt", "input", "output"];
        let cmd = McrpCommand::try_parse_from(args);
        assert!(cmd.is_ok());

        // Test decrypt command parsing
        let args = vec![
            "mcrputil",
            "decrypt",
            "input",
            "output",
            "--key",
            "12345678901234567890123456789012",
        ];
        let cmd = McrpCommand::try_parse_from(args);
        assert!(cmd.is_ok());
    }
}
