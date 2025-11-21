//! File operations for resource pack processing

use std::fs::{copy, create_dir_all, File};
use std::io::{Read, Write};
use std::path::Path;

use crate::error::Result;

/// Processes a JSON file by validating and optionally minifying/prettifying it
///
/// # Arguments
///
/// * `input_path` - Path to the input JSON file
/// * `output_path` - Path to the output JSON file
/// * `prettify` - If true, prettify the JSON; if false, minify it
///
/// # Returns
///
/// `Ok(true)` if the file was processed as JSON, `Ok(false)` if it was copied as-is,
/// `Err(McrpError)` on failure
pub fn process_json_file(
    input_path: impl AsRef<Path>,
    output_path: impl AsRef<Path>,
    prettify: bool,
) -> Result<bool> {
    let input_path = input_path.as_ref();
    let output_path = output_path.as_ref();

    // Ensure output directory exists
    if let Some(parent) = output_path.parent() {
        create_dir_all(parent)?;
    }

    // Try to parse as JSON
    let file = File::open(input_path)?;
    match serde_json::from_reader::<_, serde_json::Value>(file) {
        Ok(value) => {
            let output_file = File::create(output_path)?;
            if prettify {
                serde_json::to_writer_pretty(output_file, &value)?;
            } else {
                serde_json::to_writer(output_file, &value)?;
            }
            Ok(true)
        }
        Err(_) => {
            // Not valid JSON, just copy the file
            copy(input_path, output_path)?;
            Ok(false)
        }
    }
}

/// Reads a file into a byte vector, optionally processing JSON
///
/// # Arguments
///
/// * `path` - Path to the file to read
/// * `process_json` - If true and file is JSON, minify it
///
/// # Returns
///
/// `Ok(Vec<u8>)` containing the file contents, `Err(McrpError)` on failure
pub fn read_file_contents(path: impl AsRef<Path>, process_json: bool) -> Result<Vec<u8>> {
    let path = path.as_ref();
    let mut file = File::open(path)?;
    let mut buffer = Vec::new();

    if process_json && path.extension().and_then(|s| s.to_str()) == Some("json") {
        // Try to parse and minify JSON
        match serde_json::from_reader::<_, serde_json::Value>(&file) {
            Ok(value) => {
                buffer = serde_json::to_vec(&value)?;
            }
            Err(_) => {
                // Not valid JSON, read as-is
                file.read_to_end(&mut buffer)?;
            }
        }
    } else {
        file.read_to_end(&mut buffer)?;
    }

    Ok(buffer)
}

/// Writes data to a file, creating parent directories if needed
///
/// # Arguments
///
/// * `path` - Path to the file to write
/// * `data` - Data to write to the file
///
/// # Returns
///
/// `Ok(())` on success, `Err(McrpError)` on failure
pub fn write_file_contents(path: impl AsRef<Path>, data: &[u8]) -> Result<()> {
    let path = path.as_ref();

    // Ensure parent directory exists
    if let Some(parent) = path.parent() {
        create_dir_all(parent)?;
    }

    let mut file = File::create(path)?;
    file.write_all(data)?;
    Ok(())
}

/// Copies a file, creating parent directories if needed
///
/// # Arguments
///
/// * `from` - Source file path
/// * `to` - Destination file path
///
/// # Returns
///
/// `Ok(())` on success, `Err(McrpError)` on failure
pub fn copy_file(from: impl AsRef<Path>, to: impl AsRef<Path>) -> Result<()> {
    let to = to.as_ref();

    // Ensure parent directory exists
    if let Some(parent) = to.parent() {
        create_dir_all(parent)?;
    }

    copy(from, to)?;
    Ok(())
}

/// Checks if a path matches any of the provided patterns
///
/// # Arguments
///
/// * `path` - Path to check
/// * `patterns` - Slice of wildmatch patterns
///
/// # Returns
///
/// `true` if the path matches any pattern, `false` otherwise
pub fn matches_patterns(path: &str, patterns: &[wildmatch::WildMatch]) -> bool {
    patterns.iter().any(|pattern| pattern.matches(path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::TempDir;

    #[test]
    fn test_process_valid_json() {
        let temp_dir = TempDir::new().unwrap();
        let input_path = temp_dir.path().join("input.json");
        let output_path = temp_dir.path().join("output.json");

        let json_content = r#"{"name": "test", "value": 123}"#;
        let mut file = File::create(&input_path).unwrap();
        file.write_all(json_content.as_bytes()).unwrap();

        let result = process_json_file(&input_path, &output_path, true).unwrap();
        assert!(result);
        assert!(output_path.exists());
    }

    #[test]
    fn test_process_invalid_json() {
        let temp_dir = TempDir::new().unwrap();
        let input_path = temp_dir.path().join("input.txt");
        let output_path = temp_dir.path().join("output.txt");

        let content = "not json content";
        let mut file = File::create(&input_path).unwrap();
        file.write_all(content.as_bytes()).unwrap();

        let result = process_json_file(&input_path, &output_path, true).unwrap();
        assert!(!result);
        assert!(output_path.exists());
    }

    #[test]
    fn test_read_file_contents() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("test.txt");

        let content = b"test content";
        let mut file = File::create(&file_path).unwrap();
        file.write_all(content).unwrap();

        let read_content = read_file_contents(&file_path, false).unwrap();
        assert_eq!(read_content, content);
    }

    #[test]
    fn test_write_file_contents() {
        let temp_dir = TempDir::new().unwrap();
        let file_path = temp_dir.path().join("subdir/test.txt");

        let content = b"test content";
        write_file_contents(&file_path, content).unwrap();

        let mut read_content = Vec::new();
        File::open(&file_path)
            .unwrap()
            .read_to_end(&mut read_content)
            .unwrap();
        assert_eq!(read_content, content);
    }

    #[test]
    fn test_matches_patterns() {
        use wildmatch::WildMatch;

        let patterns = vec![WildMatch::new("*.json"), WildMatch::new("test_*")];

        assert!(matches_patterns("file.json", &patterns));
        assert!(matches_patterns("test_file.txt", &patterns));
        assert!(!matches_patterns("other.txt", &patterns));
    }
}
