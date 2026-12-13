use crate::{contracts::fail, AuthError, ErrorCode, Result};
use fs2::FileExt;
use std::{
    fs::{File, OpenOptions},
    path::Path,
    time::Duration,
};

pub struct CredentialLock(File);

impl CredentialLock {
    /// OS advisory locks survive neither a crash nor process exit. Secret stores are not CAS.
    pub async fn acquire(directory: &Path, key: &str) -> Result<Self> {
        let metadata = std::fs::symlink_metadata(directory)
            .map_err(|_| AuthError::new(ErrorCode::CoordinationUnavailable))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return fail(ErrorCode::CoordinationUnavailable);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return fail(ErrorCode::CoordinationUnavailable);
            }
        }
        let path = directory.join(format!("{}.lock", crate::contracts::hash(&[key])));
        if std::fs::symlink_metadata(&path)
            .is_ok_and(|m| !m.is_file() || m.file_type().is_symlink())
        {
            return fail(ErrorCode::CoordinationUnavailable);
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file =
            options.open(path).map_err(|_| AuthError::new(ErrorCode::CoordinationUnavailable))?;
        loop {
            match file.try_lock_exclusive() {
                Ok(()) => return Ok(Self(file)),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
                {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(_) => return fail(ErrorCode::CoordinationUnavailable),
            }
        }
    }
}

impl Drop for CredentialLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn st_5_lock_file_name_is_the_hash_of_the_key() {
        // spec: ST-5. Every process sharing a credential must derive the same file name.
        let directory = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))
                .unwrap();
        }
        let key = "auth-sdk:v1:8cdb4c8bb817377a6f7c95de9cfbeb408205cd3a8f3122c0ab0c323bfbafa361";
        let lock = CredentialLock::acquire(directory.path(), key).await.unwrap();
        let names: Vec<_> = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            names,
            ["339c09448576e5c05eeacaea32738382f301d31967984a0af97c5bee0e38c410.lock"]
        );
        drop(lock);
        let claude = "claude:file:/home/u/.claude/.credentials.json";
        let _lock = CredentialLock::acquire(directory.path(), claude).await.unwrap();
        assert!(directory
            .path()
            .join("0bf2428fc8055e0b91c47d971f244890fb8ed39d949daea912879f703e4f5719.lock")
            .is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn st_5_unsafe_directories_and_lock_files_are_refused() {
        // spec: ST-5
        use std::os::unix::fs::{symlink, PermissionsExt};
        let key = "auth-sdk:v1:8cdb4c8bb817377a6f7c95de9cfbeb408205cd3a8f3122c0ab0c323bfbafa361";
        let refused = |dir: std::path::PathBuf| async move {
            CredentialLock::acquire(&dir, key).await.err().map(|e| e.code)
        };
        let root = tempfile::tempdir().unwrap();
        let private = root.path().join("private");
        std::fs::create_dir(&private).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
        for mode in [0o710, 0o750, 0o701, 0o777] {
            let dir = root.path().join(format!("mode-{mode:o}"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(refused(dir).await, Some(ErrorCode::CoordinationUnavailable), "{mode:o}");
        }
        let link = root.path().join("link");
        symlink(&private, &link).unwrap();
        assert_eq!(refused(link).await, Some(ErrorCode::CoordinationUnavailable), "symlinked dir");
        assert_eq!(
            refused(root.path().join("missing")).await,
            Some(ErrorCode::CoordinationUnavailable),
            "missing dir"
        );
        let file = root.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(refused(file).await, Some(ErrorCode::CoordinationUnavailable), "file");
        symlink(
            root.path().join("elsewhere"),
            private.join("339c09448576e5c05eeacaea32738382f301d31967984a0af97c5bee0e38c410.lock"),
        )
        .unwrap();
        assert_eq!(refused(private).await, Some(ErrorCode::CoordinationUnavailable), "lock link");
        assert!(!root.path().join("elsewhere").exists(), "never follows a planted link");
    }
}
