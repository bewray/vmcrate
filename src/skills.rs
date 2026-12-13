//! Small, versioned, built-in skill bundles. No external registry is consulted.
use anyhow::{Context, Result, bail};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_FILES: usize = 32;
const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_TOTAL_BYTES: u64 = 256 * 1024;

/// Metadata for a bundled skill directory.
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Skill {
    /// Stable skill identifier.
    pub id: String,
    /// Skill metadata version.
    pub version: u32,
    /// Human-readable summary.
    pub description: String,
    /// Directory containing the skill files.
    pub directory: PathBuf,
    /// Hash of the skill tree contents.
    pub hash: String,
    /// Number of files included in the tree hash.
    pub file_count: usize,
}

/// Serialized catalog view of the bundled skills.
#[derive(Debug, Serialize)]
pub struct SkillCatalog<'a> {
    /// Catalog schema version.
    pub schema_version: u32,
    /// Skills included in the catalog.
    pub skills: Vec<&'a Skill>,
}

/// Load metadata for the built-in skills.
pub fn builtin_skills() -> Result<Vec<Skill>> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("guest/skills");
    [
        (
            "code-review",
            "Generic checklist for reviewing code changes.",
        ),
        (
            "test-runner",
            "Generic checklist for running and reporting verification.",
        ),
    ]
    .into_iter()
    .map(|(id, description)| entry(&root, id, description))
    .collect()
}

fn entry(root: &Path, id: &str, description: &str) -> Result<Skill> {
    validate_text(id, "id")?;
    validate_text(description, "description")?;
    let directory = root.join(id);
    let (hash, file_count) = hash_tree(&directory)?;
    Ok(Skill {
        id: id.into(),
        version: 1,
        description: description.into(),
        directory,
        hash,
        file_count,
    })
}

fn validate_text(value: &str, label: &str) -> Result<()> {
    if value.is_empty() || value.chars().any(char::is_control) {
        bail!("skill {label} is empty or contains control characters");
    }
    Ok(())
}

/// Hash the files under `root` and return the hash and file count.
pub fn hash_tree(root: &Path) -> Result<(String, usize)> {
    let metadata = fs::symlink_metadata(root)
        .with_context(|| format!("inspect skill directory {}", root.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("skill path must be a real directory");
    }
    let mut files = Vec::<(String, PathBuf, u64)>::new();
    let mut total = 0u64;
    visit(root, root, &mut files, &mut total)?;
    if files.is_empty() || files.len() > MAX_FILES || total > MAX_TOTAL_BYTES {
        bail!("skill bundle exceeds file or size limits, or is empty");
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut digest = Sha256::new();
    for (relative, path, size) in &files {
        digest.update((relative.len() as u64).to_be_bytes());
        digest.update(relative.as_bytes());
        digest.update(size.to_be_bytes());
        let bytes = fs::read(path)?;
        digest.update(&bytes);
    }
    Ok((format!("sha256:{:x}", digest.finalize()), files.len()))
}

fn visit(
    root: &Path,
    dir: &Path,
    files: &mut Vec<(String, PathBuf, u64)>,
    total: &mut u64,
) -> Result<()> {
    for item in fs::read_dir(dir)? {
        let item = item?;
        let path = item.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            bail!("skill bundle must not contain symlinks");
        }
        if meta.is_dir() {
            visit(root, &path, files, total)?;
            continue;
        }
        if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
            bail!("skill files must be regular files no larger than {MAX_FILE_BYTES} bytes");
        }
        let rel = path.strip_prefix(root)?;
        if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
            bail!("skill path traversal is not allowed");
        }
        let relative = rel
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("skill path is not UTF-8"))?
            .replace('\\', "/");
        *total = total
            .checked_add(meta.len())
            .context("skill size overflow")?;
        files.push((relative, path, meta.len()));
        if files.len() > MAX_FILES || *total > MAX_TOTAL_BYTES {
            bail!("skill bundle exceeds file or size limits");
        }
    }
    Ok(())
}

/// Build a versioned catalog view for the supplied skills.
pub fn catalog_document(skills: &[Skill]) -> SkillCatalog<'_> {
    SkillCatalog {
        schema_version: 1,
        skills: skills.iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn temp() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "vmcrate-skill-test-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn builtins_have_stable_valid_hashes() {
        let a = builtin_skills().unwrap();
        let b = builtin_skills().unwrap();
        assert_eq!(
            a.iter().map(|x| x.id.as_str()).collect::<Vec<_>>(),
            ["code-review", "test-runner"]
        );
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.hash, y.hash);
            assert!(x.hash.starts_with("sha256:"));
            assert_eq!(x.file_count, 1);
        }
    }

    #[test]
    fn rejects_symlink_and_oversized_file() {
        let root = temp();
        let target = root.join("target");
        fs::write(&target, b"ok").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, root.join("link")).unwrap();
        #[cfg(unix)]
        assert!(hash_tree(&root).is_err());
        fs::remove_file(root.join("link")).ok();
        let mut f = fs::File::create(root.join("large")).unwrap();
        f.write_all(&vec![b'x'; MAX_FILE_BYTES as usize + 1])
            .unwrap();
        assert!(hash_tree(&root).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn rejects_control_characters_and_traversal_directory() {
        assert!(validate_text("bad\nid", "id").is_err());
        let root = temp();
        assert!(hash_tree(&root.join("missing/../outside")).is_err());
        let _ = fs::remove_dir_all(root);
    }
}
