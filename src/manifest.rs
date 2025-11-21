//! Minecraft resource pack manifest structures and operations

use serde::{Deserialize, Serialize};
use std::fs::File;
use std::path::Path;

use crate::error::{McrpError, Result};

/// Represents a Minecraft resource pack manifest
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Manifest {
    /// Manifest header containing metadata
    pub header: ManifestHeader,
}

/// Manifest header containing pack metadata
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ManifestHeader {
    /// Unique identifier for the resource pack
    pub uuid: String,
}

impl Manifest {
    /// Reads and parses a manifest.json file
    ///
    /// # Arguments
    ///
    /// * `path` - Path to the directory containing manifest.json
    ///
    /// # Returns
    ///
    /// `Ok(Manifest)` on success, `Err(McrpError)` on failure
    ///
    /// # Errors
    ///
    /// Returns `McrpError::Io` if the file cannot be opened
    /// Returns `McrpError::Json` if the file cannot be parsed
    /// Returns `McrpError::InvalidManifest` if the manifest is invalid
    pub fn read_from_dir(path: impl AsRef<Path>) -> Result<Self> {
        let manifest_path = path.as_ref().join("manifest.json");
        let file = File::open(&manifest_path).map_err(|e| {
            McrpError::InvalidManifest(format!(
                "Failed to open manifest.json at {:?}: {}",
                manifest_path, e
            ))
        })?;

        serde_json::from_reader(file).map_err(|e| {
            McrpError::InvalidManifest(format!("Failed to parse manifest.json: {}", e))
        })
    }

    /// Gets the UUID from the manifest
    ///
    /// # Returns
    ///
    /// A reference to the UUID string
    pub fn uuid(&self) -> &str {
        &self.header.uuid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn test_read_valid_manifest() {
        let temp_dir = TempDir::new().unwrap();
        let manifest_path = temp_dir.path().join("manifest.json");

        let manifest_content = r#"{
            "header": {
                "uuid": "12345678-1234-1234-1234-123456789abc"
            }
        }"#;

        let mut file = File::create(&manifest_path).unwrap();
        file.write_all(manifest_content.as_bytes()).unwrap();

        let manifest = Manifest::read_from_dir(temp_dir.path()).unwrap();
        assert_eq!(manifest.uuid(), "12345678-1234-1234-1234-123456789abc");
    }

    #[test]
    fn test_read_missing_manifest() {
        let temp_dir = TempDir::new().unwrap();
        let result = Manifest::read_from_dir(temp_dir.path());
        assert!(matches!(result, Err(McrpError::InvalidManifest(_))));
    }
}
