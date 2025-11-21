//! High-level encryption and decryption operations

use glob::glob;
use std::path::Path;
use std::str::from_utf8;
use wildmatch::WildMatch;

use crate::content::Content;
use crate::crypto::{decrypt_data, encrypt_data, generate_key};
use crate::error::{McrpError, Result};
use crate::file_ops::{
    copy_file, matches_patterns, process_json_file, read_file_contents, write_file_contents,
};
use crate::manifest::Manifest;

/// Default files that should never be encrypted
const ALWAYS_EXCLUDE: &[&str] = &["manifest.json", "pack_icon.png", "bug_pack_icon.png"];

/// Encrypts a resource pack directory
///
/// # Arguments
///
/// * `input` - Input directory containing the unencrypted resource pack
/// * `output` - Output directory where encrypted pack will be written
/// * `key` - Optional encryption key (will be generated if None)
/// * `exclude_patterns` - Patterns for files that should not be encrypted
///
/// # Returns
///
/// `Ok(String)` containing the encryption key used, `Err(McrpError)` on failure
pub fn encrypt(
    input: impl AsRef<Path>,
    output: impl AsRef<Path>,
    key: Option<&[u8]>,
    exclude_patterns: Vec<String>,
) -> Result<String> {
    let input = input.as_ref();
    let output = output.as_ref();

    // Generate or use provided key
    let key_bytes = match key {
        Some(k) => {
            if k.len() != 32 {
                return Err(McrpError::InvalidKeyLength {
                    expected: 32,
                    got: k.len(),
                });
            }
            k.to_vec()
        }
        None => generate_key(),
    };

    // Read manifest to verify pack and get content ID
    let manifest = Manifest::read_from_dir(input)?;
    let content_id = manifest.uuid();

    // Parse exclude patterns
    let exclude_patterns: Vec<WildMatch> = exclude_patterns
        .iter()
        .map(|pattern| WildMatch::new(pattern))
        .collect();

    // Process all files
    let mut content = Content::new();
    let pattern = format!("{}/**/*", input.display());

    for entry in glob(&pattern)
        .map_err(|e| McrpError::PathError(format!("Failed to glob directory: {}", e)))?
    {
        let input_entry_path =
            entry.map_err(|e| McrpError::PathError(format!("Failed to read path: {}", e)))?;

        if !input_entry_path.is_file() {
            continue;
        }

        // Get relative path
        let relative_path = input_entry_path
            .strip_prefix(input)
            .map_err(|e| McrpError::PathError(format!("Failed to strip prefix: {}", e)))?
            .to_str()
            .ok_or_else(|| McrpError::PathError("Invalid UTF-8 in path".to_string()))?
            .replace('\\', "/");

        let output_entry_path = output.join(&relative_path);

        // Check if file should be excluded from encryption
        let should_exclude = ALWAYS_EXCLUDE.contains(&relative_path.as_str())
            || matches_patterns(&relative_path, &exclude_patterns);

        if should_exclude {
            // Copy or process without encryption
            if input_entry_path != output_entry_path {
                if relative_path.ends_with(".json") {
                    process_json_file(&input_entry_path, &output_entry_path, false)?;
                } else {
                    copy_file(&input_entry_path, &output_entry_path)?;
                }
                println!("Copied {}", relative_path);
            }
            content.add_entry(relative_path, None);
        } else {
            // Encrypt the file
            let file_key = generate_key();
            let file_key_str = from_utf8(&file_key)
                .map_err(|e| McrpError::CryptoError(format!("Invalid key encoding: {}", e)))?
                .to_owned();

            // Read and optionally minify JSON
            let mut buffer =
                read_file_contents(&input_entry_path, relative_path.ends_with(".json"))?;

            // Encrypt
            encrypt_data(&mut buffer, &file_key)?;

            // Write encrypted file
            write_file_contents(&output_entry_path, &buffer)?;

            println!("Encrypted {} with key {}", relative_path, file_key_str);
            content.add_entry(relative_path, Some(file_key_str));
        }
    }

    // Write encrypted content list
    content.write_encrypted(output, content_id, &key_bytes)?;

    let key_str = from_utf8(&key_bytes)
        .map_err(|e| McrpError::CryptoError(format!("Invalid key encoding: {}", e)))?
        .to_owned();

    println!("Encryption finished, key: {}", key_str);
    Ok(key_str)
}

/// Decrypts a resource pack directory
///
/// # Arguments
///
/// * `input` - Input directory containing the encrypted resource pack
/// * `output` - Output directory where decrypted pack will be written
/// * `key` - Decryption key
///
/// # Returns
///
/// `Ok(())` on success, `Err(McrpError)` on failure
pub fn decrypt(input: impl AsRef<Path>, output: impl AsRef<Path>, key: &[u8]) -> Result<()> {
    let input = input.as_ref();
    let output = output.as_ref();

    if key.len() != 32 {
        return Err(McrpError::InvalidKeyLength {
            expected: 32,
            got: key.len(),
        });
    }

    // Read and decrypt content list
    let mut content = Content::read_encrypted(input, key)?;

    // Remove duplicates
    content.deduplicate();

    // Process all content entries
    for entry in &content.content {
        let input_entry_path = input.join(&entry.path);
        if !input_entry_path.is_file() {
            println!("Warning: File not found: {}", entry.path);
            continue;
        }

        let output_entry_path = output.join(&entry.path);

        match &entry.key {
            None => {
                // File is not encrypted, just copy
                if input_entry_path != output_entry_path {
                    if entry.path.ends_with(".json") {
                        process_json_file(&input_entry_path, &output_entry_path, true)?;
                    } else {
                        copy_file(&input_entry_path, &output_entry_path)?;
                    }
                    println!("Copied {}", entry.path);
                }
            }
            Some(file_key) => {
                // Decrypt the file
                let key_bytes = file_key.as_bytes();
                if key_bytes.len() != 32 {
                    println!(
                        "Warning: Invalid key length for {}. Expected 32, got {}. Skipping.",
                        entry.path,
                        key_bytes.len()
                    );
                    continue;
                }

                let mut buffer = read_file_contents(&input_entry_path, false)?;
                decrypt_data(&mut buffer, key_bytes)?;

                // Process JSON if applicable
                if entry.path.ends_with(".json") {
                    match serde_json::from_slice::<serde_json::Value>(&buffer) {
                        Ok(value) => {
                            let output_file = std::fs::File::create(&output_entry_path)?;
                            serde_json::to_writer_pretty(output_file, &value)?;
                        }
                        Err(_) => {
                            write_file_contents(&output_entry_path, &buffer)?;
                        }
                    }
                } else {
                    write_file_contents(&output_entry_path, &buffer)?;
                }

                println!("Decrypted {} with key {}", entry.path, file_key);
            }
        }
    }

    println!("Decryption finished");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{create_dir_all, File};
    use std::io::Write;
    use tempfile::TempDir;

    fn create_test_pack(dir: &Path) {
        create_dir_all(dir).unwrap();

        // Create manifest
        let manifest_content = r#"{
            "header": {
                "uuid": "test-uuid-1234"
            }
        }"#;
        let mut file = File::create(dir.join("manifest.json")).unwrap();
        file.write_all(manifest_content.as_bytes()).unwrap();

        // Create test file
        let mut file = File::create(dir.join("test.txt")).unwrap();
        file.write_all(b"test content").unwrap();
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let temp_dir = TempDir::new().unwrap();
        let input_dir = temp_dir.path().join("input");
        let encrypted_dir = temp_dir.path().join("encrypted");
        let decrypted_dir = temp_dir.path().join("decrypted");

        create_test_pack(&input_dir);

        // Encrypt
        let key = encrypt(&input_dir, &encrypted_dir, None, vec![]).unwrap();
        assert!(encrypted_dir.join("contents.json").exists());

        // Decrypt
        decrypt(&encrypted_dir, &decrypted_dir, key.as_bytes()).unwrap();
        assert!(decrypted_dir.join("manifest.json").exists());
        assert!(decrypted_dir.join("test.txt").exists());
    }
}
