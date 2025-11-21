//! Content list structures and operations for encrypted resource packs

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use crate::crypto::{decrypt_data, encrypt_data};
use crate::error::{McrpError, Result};

/// Represents the content list of an encrypted resource pack
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Content {
    /// List of content entries
    pub content: Vec<ContentEntry>,
}

/// Represents a single file entry in the content list
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ContentEntry {
    /// Relative path to the file
    pub path: String,
    /// Optional encryption key for this file (None if not encrypted)
    pub key: Option<String>,
}

impl Content {
    /// Creates a new empty content list
    pub fn new() -> Self {
        Self {
            content: Vec::new(),
        }
    }

    /// Adds a content entry to the list
    ///
    /// # Arguments
    ///
    /// * `path` - Relative path to the file
    /// * `key` - Optional encryption key
    pub fn add_entry(&mut self, path: String, key: Option<String>) {
        self.content.push(ContentEntry { path, key });
    }

    /// Writes the encrypted content list to a contents.json file
    ///
    /// # Arguments
    ///
    /// * `output_path` - Directory where contents.json will be created
    /// * `content_id` - UUID of the resource pack
    /// * `key` - Encryption key for the content list
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, `Err(McrpError)` on failure
    pub fn write_encrypted(
        &self,
        output_path: impl AsRef<Path>,
        content_id: &str,
        key: &[u8],
    ) -> Result<()> {
        let contents_path = output_path.as_ref().join("contents.json");
        let mut file = File::create(contents_path)?;

        // Write header
        file.write_all(&[0x00u8, 0x00u8, 0x00u8, 0x00u8])?; // version
        file.write_all(&[0xFCu8, 0xB9u8, 0xCFu8, 0x9Bu8])?; // magic
        file.seek(SeekFrom::Start(0x10))?;

        // Write content ID
        let id_bytes = content_id.as_bytes();
        file.write_all(&[id_bytes.len() as u8])?;
        file.write_all(id_bytes)?;

        // Encrypt and write content list
        let mut buffer = serde_json::to_vec(&self)?;
        encrypt_data(&mut buffer, key)?;
        file.seek(SeekFrom::Start(0x100))?;
        file.write_all(&buffer)?;

        Ok(())
    }

    /// Reads and decrypts a content list from a contents.json file
    ///
    /// # Arguments
    ///
    /// * `input_path` - Directory containing contents.json
    /// * `key` - Decryption key for the content list
    ///
    /// # Returns
    ///
    /// `Ok(Content)` on success, `Err(McrpError)` on failure
    pub fn read_encrypted(input_path: impl AsRef<Path>, key: &[u8]) -> Result<Self> {
        let contents_path = input_path.as_ref().join("contents.json");
        let mut file = File::open(&contents_path).map_err(|e| {
            McrpError::InvalidContents(format!("Failed to open contents.json: {}", e))
        })?;

        // Read encrypted content list
        let mut buffer = Vec::new();
        file.seek(SeekFrom::Start(0x100))?;
        file.read_to_end(&mut buffer)?;

        // Decrypt
        decrypt_data(&mut buffer, key)?;

        // Parse JSON
        serde_json::from_slice::<Content>(&buffer).map_err(|e| {
            McrpError::InvalidContents(format!(
                "Failed to parse contents.json (key might be wrong): {}",
                e
            ))
        })
    }

    /// Removes duplicate entries, keeping only the first occurrence
    pub fn deduplicate(&mut self) {
        self.content.sort_by(|a, b| a.path.cmp(&b.path));
        self.content.dedup_by(|a, b| a.path == b.path);
    }
}

impl Default for Content {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::generate_key;
    use tempfile::TempDir;

    #[test]
    fn test_content_creation() {
        let mut content = Content::new();
        assert_eq!(content.content.len(), 0);

        content.add_entry("test.json".to_string(), Some("key123".to_string()));
        assert_eq!(content.content.len(), 1);
        assert_eq!(content.content[0].path, "test.json");
    }

    #[test]
    fn test_content_deduplication() {
        let mut content = Content::new();
        content.add_entry("file1.json".to_string(), None);
        content.add_entry("file2.json".to_string(), None);
        content.add_entry("file1.json".to_string(), Some("key".to_string()));

        content.deduplicate();
        assert_eq!(content.content.len(), 2);
    }

    #[test]
    fn test_write_and_read_encrypted() {
        let temp_dir = TempDir::new().unwrap();
        let key = generate_key();

        let mut content = Content::new();
        content.add_entry("test.json".to_string(), Some("testkey".to_string()));
        content.add_entry("data.png".to_string(), None);

        // Write
        content
            .write_encrypted(temp_dir.path(), "test-uuid-1234", &key)
            .unwrap();

        // Read back
        let read_content = Content::read_encrypted(temp_dir.path(), &key).unwrap();
        assert_eq!(read_content.content.len(), 2);
        assert_eq!(read_content.content[0].path, "test.json");
    }
}
