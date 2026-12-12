//! Where archives are kept: a folder on this machine (another disk, a
//! mounted share) or an S3-compatible bucket.

use crate::{
    error::{BackupError, Result},
    s3::{self, S3, S3Config},
};
use std::path::{Path, PathBuf};

/// An archive in a target.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Stored {
    pub name: String,
    pub size: u64,
}

pub enum Target {
    Local(PathBuf),
    S3(Box<S3>),
}

impl std::fmt::Debug for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Local(p) => write!(f, "Local({})", p.display()),
            Target::S3(s) => write!(f, "{s:?}"),
        }
    }
}

/// Checks an archive name before it is used as a file or object name.
pub fn check_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 200
        || name.starts_with('.')
        || !name.ends_with(".rxb")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(BackupError::Invalid(format!(
            "{name:?} is not an archive name"
        )));
    }
    Ok(())
}

/// Checks a local backup folder.
pub fn check_local(path: &Path, data_dir: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(BackupError::Invalid(
            "the backup folder must be a full path, like /var/backups/rexmail".into(),
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(BackupError::Invalid(
            "the backup folder may not contain ..".into(),
        ));
    }
    let blobs = data_dir.join("blobs");
    if path.starts_with(&blobs) || path == data_dir {
        return Err(BackupError::Invalid(
            "pick a folder outside the mail store".into(),
        ));
    }
    Ok(())
}

impl Target {
    pub fn local(path: PathBuf) -> Self {
        Target::Local(path)
    }

    pub fn s3(cfg: S3Config) -> Result<Self> {
        Ok(Target::S3(Box::new(S3::new(cfg)?)))
    }

    /// For a local folder, where an archive is (or will be) on disk.
    pub fn local_path(&self, name: &str) -> Option<PathBuf> {
        match self {
            Target::Local(dir) => Some(dir.join(name)),
            Target::S3(_) => None,
        }
    }

    pub fn ensure(&self) -> Result<()> {
        if let Target::Local(dir) = self {
            std::fs::create_dir_all(dir)?;
            crate::archive::private_dir(dir)?;
        }
        Ok(())
    }

    /// Stores the finished archive at `file` as `name`. For a local folder
    /// the file must already be in that folder (written as a hidden
    /// partial file) and is renamed into place.
    pub async fn put(&self, name: &str, file: &Path) -> Result<()> {
        check_name(name)?;
        match self {
            Target::Local(dir) => {
                let dest = dir.join(name);
                if file != dest {
                    tokio::fs::rename(file, &dest).await?;
                }
                Ok(())
            }
            Target::S3(s) => s.put_file(name, file).await,
        }
    }

    /// Fetches an archive into `dest` (a new file), unless it is already
    /// on disk here; returns where it is.
    pub async fn fetch(&self, name: &str, dest: &Path) -> Result<PathBuf> {
        check_name(name)?;
        match self {
            Target::Local(dir) => {
                let p = dir.join(name);
                if !p.is_file() {
                    return Err(BackupError::NotFound(format!(
                        "{name} in {}",
                        dir.display()
                    )));
                }
                Ok(p)
            }
            Target::S3(s) => {
                s.get_file(name, dest).await?;
                Ok(dest.to_path_buf())
            }
        }
    }

    /// Reads an archive's header without fetching all of it.
    pub async fn header(&self, name: &str) -> Result<crate::format::Header> {
        check_name(name)?;
        let start = match self {
            Target::Local(dir) => {
                let mut f = std::fs::File::open(dir.join(name))?;
                let mut buf = Vec::new();
                std::io::Read::read_to_end(&mut std::io::Read::take(&mut f, 70 * 1024), &mut buf)?;
                buf
            }
            Target::S3(s) => s.get_start(name, 70 * 1024).await?,
        };
        Ok(crate::format::read_header(&mut &start[..])?.0)
    }

    pub async fn list(&self) -> Result<Vec<Stored>> {
        let mut out = match self {
            Target::Local(dir) => {
                let mut v = Vec::new();
                if dir.exists() {
                    let mut rd = tokio::fs::read_dir(dir).await?;
                    while let Some(e) = rd.next_entry().await? {
                        let name = e.file_name().to_string_lossy().into_owned();
                        if check_name(&name).is_ok() && e.file_type().await?.is_file() {
                            v.push(Stored {
                                name,
                                size: e.metadata().await?.len(),
                            });
                        }
                    }
                }
                v
            }
            Target::S3(s) => s
                .list()
                .await?
                .into_iter()
                .filter(|o| check_name(&o.name).is_ok())
                .map(|o| Stored {
                    name: o.name,
                    size: o.size,
                })
                .collect(),
        };
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn delete(&self, name: &str) -> Result<()> {
        check_name(name)?;
        match self {
            Target::Local(dir) => match tokio::fs::remove_file(dir.join(name)).await {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => Ok(()),
            },
            Target::S3(s) => s.delete(name).await,
        }
    }

    pub async fn exists(&self, name: &str) -> Result<bool> {
        check_name(name)?;
        match self {
            Target::Local(dir) => Ok(dir.join(name).is_file()),
            Target::S3(s) => s.exists(name).await,
        }
    }

    /// Writes and removes a small test object, to check access.
    pub async fn test(&self, work: &Path) -> Result<()> {
        let name = format!("rexmail-access-check-{}.rxb", crate::format::new_id()?);
        match self {
            Target::Local(dir) => {
                self.ensure()?;
                let p = dir.join(&name);
                tokio::fs::write(&p, b"check").await?;
                tokio::fs::remove_file(&p).await?;
                Ok(())
            }
            Target::S3(s) => {
                let p = work.join(&name);
                tokio::fs::write(&p, b"check").await?;
                let r = s.put_file(&name, &p).await;
                let _ = tokio::fs::remove_file(&p).await;
                r?;
                s.delete(&name).await
            }
        }
    }
}

/// An S3 target's settings with the secret checked.
pub fn s3_config(cfg: S3Config) -> Result<S3Config> {
    s3::validate(&cfg)?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_folders() {
        assert!(check_name("rexmail-20260101-000000-full-0123.rxb").is_ok());
        for bad in ["../x.rxb", ".hidden.rxb", "a/b.rxb", "x.txt", ""] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        let data = Path::new("/var/lib/rexmail");
        assert!(check_local(Path::new("/var/backups/rexmail"), data).is_ok());
        assert!(check_local(Path::new("/var/lib/rexmail/backups"), data).is_ok());
        assert!(check_local(Path::new("relative"), data).is_err());
        assert!(check_local(Path::new("/var/lib/rexmail/blobs/x"), data).is_err());
        assert!(check_local(Path::new("/var/lib/rexmail"), data).is_err());
        assert!(check_local(Path::new("/var/../etc"), data).is_err());
    }

    #[tokio::test]
    async fn local_folder() {
        let dir = tempfile::tempdir().unwrap();
        let t = Target::local(dir.path().join("b"));
        t.ensure().unwrap();
        t.test(dir.path()).await.unwrap();
        let p = dir.path().join("b/.x.partial");
        std::fs::write(&p, b"archive").unwrap();
        t.put("a.rxb", &p).await.unwrap();
        assert_eq!(
            t.list().await.unwrap(),
            vec![Stored {
                name: "a.rxb".into(),
                size: 7
            }]
        );
        assert!(t.exists("a.rxb").await.unwrap());
        t.delete("a.rxb").await.unwrap();
        t.delete("a.rxb").await.unwrap();
        assert!(!t.exists("a.rxb").await.unwrap());
        assert!(t.fetch("a.rxb", dir.path()).await.is_err());
    }
}
