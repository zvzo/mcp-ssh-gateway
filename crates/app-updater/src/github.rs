//! GitHub Releases lookup (web endpoints first, REST API fallback).

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::config::{PreviewChannel, UpdaterConfig};
use crate::state::{same_commit, UpdateError};

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct GhAsset {
    pub(crate) name: String,
    pub(crate) browser_download_url: String,
    #[serde(default)]
    pub(crate) size: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct GhRelease {
    pub(crate) tag_name: String,
    pub(crate) name: Option<String>,
    pub(crate) body: Option<String>,
    pub(crate) html_url: String,
    pub(crate) published_at: Option<String>,
    pub(crate) assets: Vec<GhAsset>,
    /// Not part of the JSON payload: `api` or `web`.
    pub(crate) source: Option<String>,
    /// Explicit version when it is not `tag_name` (rolling preview release,
    /// whose tag never changes).
    pub(crate) version: Option<String>,
    /// Commit SHA for preview builds.
    pub(crate) commit: Option<String>,
    /// True when this describes a rolling preview build.
    pub(crate) is_preview: bool,
}

/// `preview.json` uploaded with every preview build.
#[derive(Debug, Deserialize)]
pub(crate) struct PreviewManifest {
    pub(crate) version: String,
    #[serde(default)]
    pub(crate) commit: Option<String>,
    #[serde(default)]
    pub(crate) built_at: Option<String>,
    #[serde(default)]
    pub(crate) notes: Option<String>,
}

/// Target triple of the running binary (used for default asset names).
pub fn platform_target() -> &'static str {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        "aarch64-apple-darwin"
    }
    #[cfg(all(target_os = "macos", target_arch = "x86_64"))]
    {
        "x86_64-apple-darwin"
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        "x86_64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "aarch64-pc-windows-msvc"
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        "x86_64-unknown-linux-gnu"
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        "aarch64-unknown-linux-gnu"
    }
    #[cfg(not(any(
        all(target_os = "macos", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "windows", any(target_arch = "x86_64", target_arch = "aarch64")),
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")),
    )))]
    {
        "unsupported"
    }
}

/// Normalize `owner/repo`, HTTPS/SSH GitHub URLs or `.git` suffixes into
/// `owner/repo`.
pub fn normalize_repo(raw: &str) -> Option<String> {
    let raw = raw.trim().trim_end_matches('/');
    let raw = raw.strip_suffix(".git").unwrap_or(raw);
    let tail = raw
        .strip_prefix("https://github.com/")
        .or_else(|| raw.strip_prefix("http://github.com/"))
        .or_else(|| raw.strip_prefix("git@github.com:"))
        .unwrap_or(raw);
    let mut parts = tail.split('/').filter(|p| !p.is_empty());
    let owner = parts.next()?;
    let repo = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    Some(format!("{owner}/{repo}"))
}

pub(crate) fn http_client(
    cfg: &UpdaterConfig,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, UpdateError> {
    reqwest::Client::builder()
        .user_agent(format!("{}/{}", cfg.app_name, cfg.current_version))
        .timeout(timeout)
        .build()
        .map_err(|e| UpdateError::Upstream(format!("初始化 HTTP 客户端失败：{e}")))
}

fn http_client_no_redirect(
    cfg: &UpdaterConfig,
    timeout: std::time::Duration,
) -> Result<reqwest::Client, UpdateError> {
    reqwest::Client::builder()
        .user_agent(format!("{}/{}", cfg.app_name, cfg.current_version))
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| UpdateError::Upstream(format!("初始化 HTTP 客户端失败：{e}")))
}

fn github_token(cfg: &UpdaterConfig) -> Option<&str> {
    cfg.github_token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Pick the release archive for `target` from `assets`.
/// Returns `(asset, checksum_available)`.
pub(crate) fn select_asset(
    assets: &[GhAsset],
    asset_prefix: &str,
    target: &str,
) -> (Option<GhAsset>, bool) {
    let prefix = format!("{asset_prefix}-{target}");
    let mut chosen: Option<GhAsset> = None;
    for ext in [".tar.gz", ".zip"] {
        let exact = format!("{prefix}{ext}");
        if let Some(a) = assets.iter().find(|a| a.name == exact) {
            chosen = Some(a.clone());
            break;
        }
    }
    if chosen.is_none() {
        chosen = assets
            .iter()
            .find(|a| {
                a.name.starts_with(&prefix)
                    && (a.name.ends_with(".tar.gz") || a.name.ends_with(".zip"))
                    && !a.name.ends_with(".sha256")
            })
            .cloned();
    }
    let checksum_available = chosen
        .as_ref()
        .map(|a| {
            let sum_name = format!("{}.sha256", a.name);
            assets.iter().any(|x| x.name == sum_name)
        })
        .unwrap_or(false);
    (chosen, checksum_available)
}

pub(crate) fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("\n…（内容过长已截断）");
        out
    }
}

/// Look up the release candidate for a check: the newest stable release, or —
/// when the preview channel is enabled — the newer of the stable release and
/// the rolling preview build.
pub(crate) async fn fetch_candidate_release(
    cfg: &UpdaterConfig,
    preview_channel: bool,
) -> Result<GhRelease, UpdateError> {
    let preview_cfg = if preview_channel {
        cfg.preview.as_ref()
    } else {
        None
    };
    let Some(preview_cfg) = preview_cfg else {
        return fetch_release_with_fallback(cfg, None).await;
    };
    let stable = fetch_release_with_fallback(cfg, None).await;
    let preview = match fetch_release_with_fallback(cfg, Some(preview_cfg)).await {
        Ok(release) => {
            // A preview build of the exact commit that is already running is
            // not an update, even though its `-preview.<n>` version compares
            // higher (e.g. the release commit was also built by the main
            // preview workflow).
            if same_commit(release.commit.as_deref(), cfg.current_commit.as_deref()) {
                tracing::debug!(
                    "preview build {} is from the running commit; ignoring it",
                    release.commit.as_deref().unwrap_or("")
                );
                None
            } else {
                Some(release)
            }
        }
        Err(e) => {
            tracing::debug!("preview release lookup failed: {}", e.message());
            None
        }
    };
    match (stable, preview) {
        (Ok(stable), Some(preview)) => {
            if crate::state::is_newer(&release_version(&preview), &release_version(&stable)) {
                Ok(preview)
            } else {
                Ok(stable)
            }
        }
        (Ok(stable), None) => Ok(stable),
        (Err(e), Some(preview)) => {
            tracing::warn!(
                "stable release lookup failed ({}); falling back to preview build",
                e.message()
            );
            Ok(preview)
        }
        (Err(e), None) => Err(e),
    }
}

async fn fetch_release_with_fallback(
    cfg: &UpdaterConfig,
    preview: Option<&PreviewChannel>,
) -> Result<GhRelease, UpdateError> {
    let label = if preview.is_some() { "preview" } else { "release" };
    let web = match preview {
        Some(p) => fetch_preview_release_web(cfg, p).await,
        None => fetch_latest_release_web(cfg).await,
    };
    match web {
        Ok(release) => Ok(release),
        Err(web_err) => {
            tracing::warn!(
                "GitHub {label} web lookup failed ({}); trying API fallback",
                web_err.message()
            );
            if cfg.force_web_only {
                return Err(web_err);
            }
            let api = match preview {
                Some(p) => fetch_preview_release_api(cfg, p).await,
                None => fetch_latest_release_api(cfg).await,
            };
            match api {
                Ok(release) => Ok(release),
                Err(api_err) => {
                    tracing::warn!("GitHub {label} API fallback failed: {}", api_err.message());
                    Err(UpdateError::Upstream(format!(
                        "{}；API 兜底查询也失败：{}",
                        web_err.message(),
                        api_err.message()
                    )))
                }
            }
        }
    }
}

/// Version of a release: the explicit override (rolling preview release) or
/// the tag with any leading `v` stripped.
pub(crate) fn release_version(release: &GhRelease) -> String {
    release
        .version
        .clone()
        .unwrap_or_else(|| release.tag_name.trim().trim_start_matches(['v', 'V']).to_string())
}

async fn fetch_latest_release_api(cfg: &UpdaterConfig) -> Result<GhRelease, UpdateError> {
    let url = format!("https://api.github.com/repos/{}/releases/latest", cfg.repo);
    fetch_api_release(
        cfg,
        &url,
        "尚未发布任何 GitHub Release（或仓库不存在 / 为私有仓库且未配置 GitHub Token）",
    )
    .await
}

async fn fetch_preview_release_api(
    cfg: &UpdaterConfig,
    preview: &PreviewChannel,
) -> Result<GhRelease, UpdateError> {
    let url = format!(
        "https://api.github.com/repos/{}/releases/tags/{}",
        cfg.repo, preview.tag
    );
    let mut release = fetch_api_release(
        cfg,
        &url,
        "尚未发布预览版构建（main 分支尚未生成 preview 预发布版本）",
    )
    .await?;
    let manifest_asset = release
        .assets
        .iter()
        .find(|a| a.name == preview.manifest_asset)
        .cloned()
        .ok_or_else(|| {
            UpdateError::Upstream(format!(
                "预览版发布缺少 {} 清单",
                preview.manifest_asset
            ))
        })?;
    let client = http_client(cfg, cfg.api_timeout)?;
    let mut req = client.get(&manifest_asset.browser_download_url);
    if let Some(token) = github_token(cfg) {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("下载预览版清单失败：{e}")))?;
    if !resp.status().is_success() {
        return Err(UpdateError::Upstream(format!(
            "下载预览版清单失败：HTTP {}",
            resp.status().as_u16()
        )));
    }
    let manifest: PreviewManifest = resp
        .json()
        .await
        .map_err(|e| UpdateError::Upstream(format!("解析预览版清单失败：{e}")))?;
    let version = manifest
        .version
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    if version.is_empty() {
        return Err(UpdateError::Upstream("预览版清单缺少版本号".into()));
    }
    release.version = Some(version);
    if let Some(notes) = manifest.notes.filter(|n| !n.trim().is_empty()) {
        release.body = Some(notes);
    }
    release.published_at = manifest.built_at.or(release.published_at);
    release.commit = manifest.commit;
    release.is_preview = true;
    Ok(release)
}

async fn fetch_api_release(
    cfg: &UpdaterConfig,
    url: &str,
    not_found: &str,
) -> Result<GhRelease, UpdateError> {
    let client = http_client(cfg, cfg.api_timeout)?;
    let mut req = client
        .get(url)
        .header("Accept", "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(token) = github_token(cfg) {
        req = req.bearer_auth(token);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("无法连接 GitHub：{e}")))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdateError::Upstream(not_found.to_string()));
    }
    if !status.is_success() {
        let remaining = resp
            .headers()
            .get("x-ratelimit-remaining")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let reset = resp
            .headers()
            .get("x-ratelimit-reset")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<i64>().ok())
            .and_then(|ts| DateTime::from_timestamp(ts, 0))
            .map(|dt| dt.with_timezone(&Utc).format("%H:%M").to_string());
        let hint = if status.as_u16() == 403 || status.as_u16() == 429 {
            match (remaining == "0", reset) {
                (true, Some(t)) => format!(
                    "（GitHub API 匿名配额已用尽，约 {t} UTC 重置；可配置 GitHub Token）"
                ),
                _ => "（可能触发了 GitHub API 限流或 IP 限制，可配置 GitHub Token）".into(),
            }
        } else {
            String::new()
        };
        return Err(UpdateError::Upstream(format!(
            "GitHub Releases API 返回 HTTP {}{}",
            status.as_u16(),
            hint
        )));
    }
    let mut release = resp
        .json::<GhRelease>()
        .await
        .map_err(|e| UpdateError::Upstream(format!("解析 GitHub Release 响应失败：{e}")))?;
    release.source = Some("api".into());
    Ok(release)
}

/// Web-based stable release lookup that does not consume GitHub API quota:
/// 1. `GET /releases/latest` → 302 `Location: .../releases/tag/<tag>`
/// 2. probe `<asset>.sha256` and the asset itself (`Range: bytes=0-0`) on
///    `github.com/<repo>/releases/download/<tag>/<name>` (matched by target)
/// 3. read release notes from `/releases.atom` (best effort)
async fn fetch_latest_release_web(cfg: &UpdaterConfig) -> Result<GhRelease, UpdateError> {
    let repo = &cfg.repo;
    let client = http_client_no_redirect(cfg, cfg.api_timeout)?;
    let resp = client
        .get(format!("https://github.com/{repo}/releases/latest"))
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("无法连接 GitHub：{e}")))?;
    let status = resp.status();
    let tag = if status.is_redirection() {
        resp.headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .and_then(|loc| loc.rsplit("/releases/tag/").next())
            .map(|t| t.split(['?', '#']).next().unwrap_or(t).trim_end_matches('/'))
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .ok_or_else(|| UpdateError::Upstream("GitHub 发布页重定向缺少版本标签".into()))?
    } else if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdateError::Upstream(
            "尚未发布任何 GitHub Release（或仓库不存在 / 为私有仓库）".into(),
        ));
    } else {
        return Err(UpdateError::Upstream(format!(
            "GitHub 发布页返回 HTTP {}",
            status.as_u16()
        )));
    };

    let client_follow = http_client(cfg, cfg.api_timeout)?;
    let assets = probe_web_assets(cfg, repo, &tag, &client_follow).await;
    let (published_at, notes) = fetch_atom_release(cfg, &client_follow, repo, &tag).await;
    Ok(GhRelease {
        tag_name: tag.clone(),
        name: Some(tag.clone()),
        body: notes,
        html_url: format!("https://github.com/{repo}/releases/tag/{tag}"),
        published_at,
        assets,
        source: Some("web".into()),
        version: None,
        commit: None,
        is_preview: false,
    })
}

/// Web-based preview lookup: read the manifest of the rolling preview
/// prerelease, then probe the platform archive next to it.
async fn fetch_preview_release_web(
    cfg: &UpdaterConfig,
    preview: &PreviewChannel,
) -> Result<GhRelease, UpdateError> {
    let repo = &cfg.repo;
    let client = http_client(cfg, cfg.api_timeout)?;
    let manifest_url = format!(
        "https://github.com/{repo}/releases/download/{}/{}",
        preview.tag, preview.manifest_asset
    );
    let resp = client
        .get(&manifest_url)
        .send()
        .await
        .map_err(|e| UpdateError::Upstream(format!("无法连接 GitHub：{e}")))?;
    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(UpdateError::Upstream(
            "尚未发布预览版构建（main 分支尚未生成 preview 预发布版本）".into(),
        ));
    }
    if !status.is_success() {
        return Err(UpdateError::Upstream(format!(
            "GitHub 预览版清单返回 HTTP {}",
            status.as_u16()
        )));
    }
    let manifest: PreviewManifest = resp
        .json()
        .await
        .map_err(|e| UpdateError::Upstream(format!("解析预览版清单失败：{e}")))?;
    let version = manifest
        .version
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    if version.is_empty() {
        return Err(UpdateError::Upstream("预览版清单缺少版本号".into()));
    }
    let assets = probe_web_assets(cfg, repo, &preview.tag, &client).await;
    Ok(GhRelease {
        tag_name: preview.tag.clone(),
        version: Some(version),
        name: Some(preview.name.clone()),
        body: manifest.notes.filter(|n| !n.trim().is_empty()),
        html_url: format!("https://github.com/{repo}/releases/tag/{}", preview.tag),
        published_at: manifest.built_at,
        assets,
        source: Some("web".into()),
        commit: manifest.commit,
        is_preview: true,
    })
}

/// Probe `github.com/<repo>/releases/download/<tag>/<asset>` for the running
/// platform and mirror the result in the API asset shape: the archive plus
/// its `.sha256` companion when the checksum file is published.
async fn probe_web_assets(
    cfg: &UpdaterConfig,
    repo: &str,
    tag: &str,
    client: &reqwest::Client,
) -> Vec<GhAsset> {
    let exts: [&str; 2] = if cfg!(target_os = "windows") {
        [".zip", ".tar.gz"]
    } else {
        [".tar.gz", ".zip"]
    };
    for ext in exts {
        let name = format!("{}-{}{}", cfg.asset_prefix, cfg.target, ext);
        let url = format!("https://github.com/{repo}/releases/download/{tag}/{name}");
        if let Some((size, has_sum)) = probe_release_asset(client, &url).await {
            let mut assets = vec![GhAsset {
                browser_download_url: url.clone(),
                name: name.clone(),
                size: size.unwrap_or(0),
            }];
            if has_sum {
                assets.push(GhAsset {
                    name: format!("{name}.sha256"),
                    browser_download_url: format!("{url}.sha256"),
                    size: 0,
                });
            }
            return assets;
        }
    }
    Vec::new()
}

/// Returns `(size, checksum_available)` when the asset URL exists.
async fn probe_release_asset(client: &reqwest::Client, url: &str) -> Option<(Option<u64>, bool)> {
    let sum_url = format!("{url}.sha256");
    let has_sum = match client.get(&sum_url).send().await {
        Ok(r) => {
            tracing::debug!("update: checksum probe {sum_url} -> HTTP {}", r.status().as_u16());
            r.status().is_success()
        }
        Err(e) => {
            tracing::debug!("update: checksum probe {sum_url} failed: {e}");
            return None;
        }
    };
    let probe = client
        .get(url)
        .header("Range", "bytes=0-0")
        .send()
        .await
        .ok()?;
    let ok = probe.status().is_success()
        || probe.status() == reqwest::StatusCode::PARTIAL_CONTENT;
    if !ok {
        return None;
    }
    let size = probe
        .headers()
        .get("content-range")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.rsplit('/').next())
        .and_then(|v| v.trim().parse::<u64>().ok());
    Some((size, has_sum))
}

/// Best-effort release notes from the repository atom feed.
async fn fetch_atom_release(
    cfg: &UpdaterConfig,
    client: &reqwest::Client,
    repo: &str,
    tag: &str,
) -> (Option<String>, Option<String>) {
    let Ok(resp) = client
        .get(format!("https://github.com/{repo}/releases.atom"))
        .send()
        .await
    else {
        return (None, None);
    };
    if !resp.status().is_success() {
        return (None, None);
    }
    let Ok(text) = resp.text().await else {
        return (None, None);
    };
    match extract_atom_release(&text, tag) {
        Some((notes, updated)) => (
            updated,
            notes
                .map(|n| truncate_chars(n.trim(), cfg.max_release_notes_chars))
                .filter(|n| !n.trim().is_empty()),
        ),
        None => (None, None),
    }
}

/// Find the `<entry>` for `.../releases/tag/<tag>` in a GitHub releases atom
/// feed. Returns `(notes_text, updated)`.
pub(crate) fn extract_atom_release(
    atom: &str,
    tag: &str,
) -> Option<(Option<String>, Option<String>)> {
    let needle = format!("/releases/tag/{tag}");
    for entry in atom.split("<entry>").skip(1) {
        let entry = entry.split("</entry>").next().unwrap_or(entry);
        if !entry.contains(&needle) {
            continue;
        }
        let updated = xml_tag_text(entry, "updated").map(|s| s.trim().to_string());
        let notes = xml_tag_text(entry, "content").map(|raw| html_to_text(&xml_unescape(raw)));
        return Some((notes, updated));
    }
    None
}

fn xml_tag_text<'a>(xml: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}");
    let start = xml.find(&open)?;
    let gt = xml[start..].find('>')? + start;
    let body_start = gt + 1;
    let close = format!("</{name}>");
    let end = xml[body_start..].find(&close)? + body_start;
    Some(&xml[body_start..end])
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&nbsp;", " ")
        .replace("&amp;", "&")
}

/// Strip HTML tags from a release body so it can be shown in the notes box.
fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push('\n');
            }
            '>' => {
                if in_tag {
                    in_tag = false;
                }
            }
            c if !in_tag => out.push(c),
            _ => {}
        }
    }
    let mut lines: Vec<&str> = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim_end();
        if trimmed.trim().is_empty() {
            if lines.last().map(|l| !l.trim().is_empty()).unwrap_or(false) {
                lines.push("");
            }
        } else {
            lines.push(trimmed);
        }
    }
    while lines.first().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.remove(0);
    }
    while lines.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        lines.pop();
    }
    let text = lines
        .iter()
        .map(|l| l.trim_start())
        .collect::<Vec<_>>()
        .join("\n");
    // Notes often contain a second layer of HTML entities (e.g. `&amp;quot;`).
    xml_unescape(&text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_release(tag: &str, version: Option<&str>, is_preview: bool) -> GhRelease {
        GhRelease {
            tag_name: tag.into(),
            name: None,
            body: None,
            html_url: String::new(),
            published_at: None,
            assets: vec![],
            source: None,
            version: version.map(str::to_string),
            commit: None,
            is_preview,
        }
    }

    #[test]
    fn atom_release_extraction() {
        let atom = r#"<?xml version="1.0"?><feed>
<entry><id>tag:github.com,2008:Repository/1/v0.0.3</id><updated>2026-12-21T10:00:00Z</updated><content type="html">&lt;p&gt;old notes&lt;/p&gt;</content></entry>
<entry><id>tag:github.com,2008:Repository/1/v0.0.4</id><link rel="alternate" type="text/html" href="https://github.com/zvzo/mcp-ssh-gateway/releases/tag/v0.0.4"/><updated>2026-12-21T15:30:00Z</updated><content type="html">&lt;h2&gt;Highlights&lt;/h2&gt;&lt;ul&gt;&lt;li&gt;Theme toggle &amp;amp; more&lt;/li&gt;&lt;li&gt;Fix &amp;quot;x&amp;quot;&lt;/li&gt;&lt;/ul&gt;</content></entry>
</feed>"#;
        let (notes, updated) = extract_atom_release(atom, "v0.0.4").expect("entry");
        assert_eq!(updated.as_deref(), Some("2026-12-21T15:30:00Z"));
        let notes = notes.unwrap();
        assert!(notes.contains("Highlights"), "{notes}");
        assert!(notes.contains("Theme toggle & more"), "{notes}");
        assert!(notes.contains("Fix \"x\""), "{notes}");
        assert!(!notes.contains("<"), "tags should be stripped: {notes}");
        assert!(extract_atom_release(atom, "v9.9.9").is_none());
    }

    #[test]
    fn repo_normalisation() {
        assert_eq!(
            normalize_repo("https://github.com/zvzo/mcp-ssh-gateway"),
            Some("zvzo/mcp-ssh-gateway".into())
        );
        assert_eq!(
            normalize_repo("https://github.com/zvzo/mcp-ssh-gateway.git"),
            Some("zvzo/mcp-ssh-gateway".into())
        );
        assert_eq!(
            normalize_repo("git@github.com:zvzo/mcp-ssh-gateway.git"),
            Some("zvzo/mcp-ssh-gateway".into())
        );
        assert_eq!(
            normalize_repo("zvzo/mcp-ssh-gateway"),
            Some("zvzo/mcp-ssh-gateway".into())
        );
        assert_eq!(normalize_repo("zvzo"), None);
    }

    #[test]
    fn asset_selection() {
        let assets = vec![
            GhAsset {
                name: "ssh-mcp-gateway-aarch64-apple-darwin.tar.gz".into(),
                browser_download_url: "https://example.com/a.tar.gz".into(),
                size: 10,
            },
            GhAsset {
                name: "ssh-mcp-gateway-aarch64-apple-darwin.tar.gz.sha256".into(),
                browser_download_url: "https://example.com/a.tar.gz.sha256".into(),
                size: 64,
            },
            GhAsset {
                name: "ssh-mcp-gateway-x86_64-pc-windows-msvc.zip".into(),
                browser_download_url: "https://example.com/w.zip".into(),
                size: 12,
            },
        ];
        let (a, sum) = select_asset(&assets, "ssh-mcp-gateway", "aarch64-apple-darwin");
        assert_eq!(a.unwrap().name, "ssh-mcp-gateway-aarch64-apple-darwin.tar.gz");
        assert!(sum);
        let (a, sum) = select_asset(&assets, "ssh-mcp-gateway", "x86_64-pc-windows-msvc");
        assert_eq!(a.unwrap().name, "ssh-mcp-gateway-x86_64-pc-windows-msvc.zip");
        assert!(!sum);
        let (a, sum) = select_asset(&assets, "ssh-mcp-gateway", "x86_64-apple-darwin");
        assert!(a.is_none());
        assert!(!sum);
    }

    #[test]
    fn preview_manifest_parsing() {
        let m: PreviewManifest = serde_json::from_str(
            r#"{"version":"0.0.12-preview.7","commit":"abc","built_at":"2026-12-23T00:00:00Z","notes":"- feat: x"}"#,
        )
        .unwrap();
        assert_eq!(m.version, "0.0.12-preview.7");
        assert_eq!(m.commit.as_deref(), Some("abc"));
        assert_eq!(m.built_at.as_deref(), Some("2026-12-23T00:00:00Z"));
        assert_eq!(m.notes.as_deref(), Some("- feat: x"));
        let minimal: PreviewManifest =
            serde_json::from_str(r#"{"version":"0.0.12-preview.8"}"#).unwrap();
        assert!(minimal.commit.is_none());
        assert!(minimal.notes.is_none());
    }

    #[test]
    fn release_version_prefers_manifest_override() {
        let preview = make_release("preview", Some("0.0.12-preview.9"), true);
        assert_eq!(release_version(&preview), "0.0.12-preview.9");
        let stable = make_release("v0.0.11", None, false);
        assert_eq!(release_version(&stable), "0.0.11");
    }
}
