//! Archive extraction, checksum helpers, binary replacement and restart.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::state::UpdateError;

/// Environment variable used on Windows to make a restarted process wait for
/// the old process to release its files and listening port.
pub const RESTART_DELAY_ENV: &str = "APP_UPDATER_RESTART_DELAY_MS";

/// Result of installing a downloaded release.
#[derive(Debug, Clone)]
pub struct InstallResult {
    /// Whether a process restart is required for the new binary to take effect.
    pub restart_required: bool,
    /// Human-readable message shown to the operator.
    pub message: String,
}

/// Information supplied to an [`Installer`] when applying an update.
#[non_exhaustive]
pub struct InstallContext {
    pub app_name: String,
    pub binary_name: String,
    /// Directory where the extracted binary is stored when in-place replacement fails.
    pub fallback_dir: PathBuf,
}

/// The downloaded and verified release payload handed to an [`Installer`].
#[non_exhaustive]
pub struct InstallRequest<'a> {
    pub version: &'a str,
    pub asset_name: &'a str,
    /// Raw archive bytes (already verified against the published SHA-256).
    pub archive: &'a [u8],
    /// Executable extracted from the archive using `binary_name`.
    pub binary: &'a [u8],
    pub sha256: &'a str,
}

/// Strategy that takes the extracted executable and applies it to the host.
///
/// The default [`ExecutableInstaller`] replaces the running executable in
/// place. Desktop apps can plug in a custom installer (e.g. to copy an app
/// bundle, run an installer package, or simply stage the file for a manual
/// update).
pub trait Installer: Send + Sync + 'static {
    fn install(
        &self,
        ctx: &InstallContext,
        request: &InstallRequest<'_>,
    ) -> Result<InstallResult, UpdateError>;
}

/// Replaces the current executable with the extracted binary. Falls back to
/// saving the binary under `fallback_dir` when the executable is not writable.
#[derive(Debug, Clone, Copy, Default)]
pub struct ExecutableInstaller;

impl Installer for ExecutableInstaller {
    fn install(
        &self,
        ctx: &InstallContext,
        request: &InstallRequest<'_>,
    ) -> Result<InstallResult, UpdateError> {
        stage_and_replace(request.binary, ctx)
    }
}

/// Parse a `sha256sum`-style file's first 64-hex token.
pub(crate) fn parse_checksum(text: &str) -> Option<String> {
    let token = text.split_whitespace().next()?;
    if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Executable file name for `binary_name` on the current platform.
pub(crate) fn binary_file_name(binary_name: &str) -> String {
    if cfg!(windows) && !binary_name.to_ascii_lowercase().ends_with(".exe") {
        format!("{binary_name}.exe")
    } else {
        binary_name.to_string()
    }
}

/// Extract the executable named `binary_name` from a `.zip` or `.tar.gz`
/// release archive.
pub fn extract_binary(
    asset_name: &str,
    archive: &[u8],
    binary_name: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, UpdateError> {
    let want = binary_file_name(binary_name);
    let max = max_bytes as usize;
    if asset_name.ends_with(".zip") {
        let reader = Cursor::new(archive);
        let mut zip = zip::ZipArchive::new(reader)
            .map_err(|e| UpdateError::Upstream(format!("解析 zip 发布包失败：{e}")))?;
        for i in 0..zip.len() {
            let mut entry = zip
                .by_index(i)
                .map_err(|e| UpdateError::Upstream(format!("读取 zip 条目失败：{e}")))?;
            if !entry.is_file() {
                continue;
            }
            let name = entry.name().rsplit('/').next().unwrap_or("");
            if name == want {
                let mut buf = Vec::with_capacity(entry.size() as usize);
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| UpdateError::Upstream(format!("解压发布包失败：{e}")))?;
                if buf.is_empty() || buf.len() > max {
                    return Err(UpdateError::Upstream("发布包中的可执行文件大小异常".into()));
                }
                return Ok(buf);
            }
        }
        Err(UpdateError::Upstream(format!(
            "发布包 {asset_name} 中未找到 {want}"
        )))
    } else if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        let decoder = flate2::read::GzDecoder::new(Cursor::new(archive));
        let mut tar = tar::Archive::new(decoder);
        let entries = tar
            .entries()
            .map_err(|e| UpdateError::Upstream(format!("解析 tar.gz 发布包失败：{e}")))?;
        for entry in entries {
            let mut entry =
                entry.map_err(|e| UpdateError::Upstream(format!("读取 tar 条目失败：{e}")))?;
            let is_file = entry.header().entry_type().is_file();
            let path = entry
                .path()
                .map_err(|e| UpdateError::Upstream(format!("读取 tar 条目路径失败：{e}")))?
                .into_owned();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if is_file && name == want {
                let mut buf = Vec::new();
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| UpdateError::Upstream(format!("解压发布包失败：{e}")))?;
                if buf.is_empty() || buf.len() > max {
                    return Err(UpdateError::Upstream("发布包中的可执行文件大小异常".into()));
                }
                return Ok(buf);
            }
        }
        Err(UpdateError::Upstream(format!(
            "发布包 {asset_name} 中未找到 {want}"
        )))
    } else {
        Err(UpdateError::Upstream(format!(
            "不支持的发布包格式：{asset_name}"
        )))
    }
}

pub(crate) fn stage_and_replace(
    bytes: &[u8],
    ctx: &InstallContext,
) -> Result<InstallResult, UpdateError> {
    let exe = std::env::current_exe()
        .map_err(|e| UpdateError::Internal(format!("无法定位当前可执行文件：{e}")))?;

    // First try to place the new binary next to the current one and swap it.
    let parent = exe.parent().unwrap_or_else(|| Path::new("."));
    let file_name = exe
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| binary_file_name(&ctx.binary_name));
    let staged: PathBuf = parent.join(format!(".{file_name}.new"));

    let write_staged = || -> std::io::Result<()> {
        std::fs::write(&staged, bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?;
        }
        Ok(())
    };

    if write_staged().is_ok() {
        let swap = swap_binary(&exe, &staged);
        match swap {
            Ok(()) => {
                return Ok(InstallResult {
                    restart_required: true,
                    message: format!("新版本已安装，请重启 {} 后生效", ctx.app_name),
                });
            }
            Err(e) => {
                let _ = std::fs::remove_file(&staged);
                tracing::warn!("failed to swap binary at {}: {e}", exe.display());
            }
        }
    }

    // Fallback: keep the extracted binary in the fallback directory and tell
    // the operator where it is so they can replace the executable manually.
    let fallback_dir = &ctx.fallback_dir;
    std::fs::create_dir_all(fallback_dir)
        .map_err(|e| UpdateError::Internal(format!("创建更新目录失败：{e}")))?;
    let fallback_name = binary_file_name(&ctx.binary_name);
    let fallback_path = fallback_dir.join(&fallback_name);
    std::fs::write(&fallback_path, bytes)
        .map_err(|e| UpdateError::Internal(format!("保存新版本文件失败：{e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&fallback_path, std::fs::Permissions::from_mode(0o755));
    }
    Ok(InstallResult {
        restart_required: false,
        message: format!(
            "新版本已下载到 {}，但无权限覆盖正在运行的程序 {}；请手动替换该文件后重启 {}",
            fallback_path.display(),
            exe.display(),
            ctx.app_name
        ),
    })
}

#[cfg(unix)]
fn swap_binary(exe: &Path, staged: &Path) -> std::io::Result<()> {
    // rename(2) atomically replaces the target; a running executable keeps
    // its old inode until the process exits.
    std::fs::rename(staged, exe)
}

#[cfg(windows)]
fn swap_binary(exe: &Path, staged: &Path) -> std::io::Result<()> {
    let old = exe.with_extension(format!(
        "{}.old",
        exe.extension().and_then(|e| e.to_str()).unwrap_or("exe")
    ));
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old)?;
    match std::fs::rename(staged, exe) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Roll back so the installation keeps working.
            let _ = std::fs::rename(&old, exe);
            Err(e)
        }
    }
}

/// Default restart implementation: on Unix `exec` the current executable with
/// the same arguments; on Windows spawn a new process (which waits for
/// [`RESTART_DELAY_ENV`]) and exit the current one.
pub fn default_restart_process() -> std::io::Result<()> {
    let exe = std::env::current_exe()?;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let err = std::process::Command::new(&exe).args(&args).exec();
        Err(err)
    }
    #[cfg(windows)]
    {
        // The new process must not open its files/ports before the old one
        // exits; it waits for this delay (handled at startup by the host).
        std::process::Command::new(&exe)
            .args(&args)
            .env(RESTART_DELAY_ENV, "1800")
            .spawn()?;
        std::process::exit(0);
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "self-restart is not supported on this platform",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn checksum_parsing() {
        let h = "a".repeat(64);
        assert_eq!(
            parse_checksum(&format!("{h}  file.tar.gz\n")),
            Some(h.clone())
        );
        assert_eq!(parse_checksum(&format!("{}\n", h.to_uppercase())), Some(h));
        assert_eq!(parse_checksum("deadbeef"), None);
        assert_eq!(parse_checksum(""), None);
    }

    #[test]
    fn extract_tar_gz_binary() {
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        {
            let mut builder = tar::Builder::new(&mut gz);
            let payload = b"fake-binary-contents";
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(
                    &mut header,
                    if cfg!(windows) {
                        "ssh-mcp-gateway-x86_64-pc-windows-msvc/ssh-mcp-gateway.exe"
                    } else {
                        "ssh-mcp-gateway-x86_64-unknown-linux-gnu/ssh-mcp-gateway"
                    },
                    &payload[..],
                )
                .unwrap();
        }
        let archive = gz.finish().unwrap();
        let name = if cfg!(windows) {
            "ssh-mcp-gateway-x86_64-pc-windows-msvc.tar.gz"
        } else {
            "ssh-mcp-gateway-x86_64-unknown-linux-gnu.tar.gz"
        };
        let out = extract_binary(name, &archive, "ssh-mcp-gateway", 1024 * 1024).unwrap();
        assert_eq!(out, b"fake-binary-contents");
    }

    #[test]
    fn extract_zip_binary() {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let want = if cfg!(windows) {
                "dist/ssh-mcp-gateway-x86_64-pc-windows-msvc/ssh-mcp-gateway.exe"
            } else {
                "dist/ssh-mcp-gateway-x86_64-unknown-linux-gnu/ssh-mcp-gateway"
            };
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file(want, opts).unwrap();
            zw.write_all(b"zip-binary").unwrap();
            zw.finish().unwrap();
        }
        let archive = buf.into_inner();
        let out = extract_binary(
            "ssh-mcp-gateway.zip",
            &archive,
            "ssh-mcp-gateway",
            1024 * 1024,
        )
        .unwrap();
        assert_eq!(out, b"zip-binary");
    }
}
