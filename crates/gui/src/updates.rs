



use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::Path, time::SystemTime};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: String,
    pub changelog_url: Option<String>,
    pub appimage_url: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cache {
    info: brossh_control::api::UpdateCheckInfo,
    manifest: Option<Manifest>,
}

pub fn cached(path: &Path) -> Option<brossh_control::api::UpdateCheckInfo> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Cache>(&b).ok())
        .map(|c| c.info)
}

pub async fn check(path: &Path, feed: &str, current: &str) -> brossh_control::api::UpdateCheckInfo {
    let checked_at = chrono::DateTime::<chrono::Utc>::from(SystemTime::now()).to_rfc3339();
    if feed.trim().is_empty() {
        return store(
            path,
            Cache {
                info: info(checked_at, "unconfigured", current, None, None, None, None),
                manifest: None,
            },
        );
    }
    let result = async {
        audit::observe(require_https(feed), "updates", "check", file!(), line!())?;
        let client = audit::observe(
            audit::observe(
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|e| format!("could not create update client: {e}")),
                "updates",
                "check",
                file!(),
                line!(),
            ),
            "updates",
            "check",
            file!(),
            line!(),
        )?;
        let response = audit::observe(
            audit::observe(
                audit::observe(
                    audit::observe(
                        client
                            .get(feed)
                            .send()
                            .await
                            .map_err(|e| format!("could not fetch update manifest: {e}")),
                        "updates",
                        "check",
                        file!(),
                        line!(),
                    ),
                    "updates",
                    "check",
                    file!(),
                    line!(),
                )?
                .error_for_status()
                .map_err(|e| format!("update feed returned an HTTP error: {e}")),
                "updates",
                "check",
                file!(),
                line!(),
            ),
            "updates",
            "check",
            file!(),
            line!(),
        )?;
        if response.content_length().is_some_and(|len| len > 64 * 1024) {
            return audit::observe(
                Err("update manifest exceeds 64 KiB".into()),
                "updates",
                "check",
                file!(),
                line!(),
            );
        }
        let bytes = audit::observe(
            audit::observe(
                response
                    .bytes()
                    .await
                    .map_err(|e| format!("could not read update manifest: {e}")),
                "updates",
                "check",
                file!(),
                line!(),
            ),
            "updates",
            "check",
            file!(),
            line!(),
        )?;
        if bytes.len() > 64 * 1024 {
            return audit::observe(
                Err("update manifest exceeds 64 KiB".into()),
                "updates",
                "check",
                file!(),
                line!(),
            );
        }
        let manifest: Manifest = audit::observe(
            audit::observe(
                serde_json::from_slice(&bytes)
                    .map_err(|e| format!("update manifest is invalid: {e}")),
                "updates",
                "check",
                file!(),
                line!(),
            ),
            "updates",
            "check",
            file!(),
            line!(),
        )?;
        audit::observe(validate(&manifest), "updates", "check", file!(), line!())?;
        let newer = audit::observe(
            version(&manifest.version),
            "updates",
            "check",
            file!(),
            line!(),
        )? > audit::observe(version(current), "updates", "check", file!(), line!())?;
        let status = if newer { "available" } else { "up_to_date" };
        Ok::<_, String>((manifest, status))
    }
    .await;
    match audit::observe(result, "updates", "check", file!(), line!()) {
        Ok((manifest, status)) => {
            let info = info(
                checked_at,
                status,
                current,
                Some(manifest.version.clone()),
                Some(manifest.size),
                manifest.changelog_url.clone(),
                None,
            );
            store(
                path,
                Cache {
                    info,
                    manifest: Some(manifest),
                },
            )
        }
        Err(reason) => store(
            path,
            Cache {
                info: info(
                    checked_at,
                    "failed",
                    current,
                    None,
                    None,
                    None,
                    Some(reason),
                ),
                manifest: None,
            },
        ),
    }
}

pub async fn stage(
    path: &Path,
    data_dir: &Path,
) -> Result<brossh_control::api::UpdateDownloadInfo, String> {
    let cache: Cache = audit::observe(
        audit::observe(
            serde_json::from_slice(&audit::observe(
                audit::observe(
                    tokio::fs::read(path)
                        .await
                        .map_err(|_| "check for updates before downloading".to_string()),
                    "updates",
                    "stage",
                    file!(),
                    line!(),
                ),
                "updates",
                "stage",
                file!(),
                line!(),
            )?)
            .map_err(|_| "the saved update check is unavailable; check again".to_string()),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    let manifest = audit::observe(
        cache
            .manifest
            .ok_or_else(|| "there is no verified update offer to download".to_string()),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    audit::observe(validate(&manifest), "updates", "stage", file!(), line!())?;
    if cache.info.status != "available" {
        return audit::observe(
            Err("there is no newer update to download".into()),
            "updates",
            "stage",
            file!(),
            line!(),
        );
    }
    let response = audit::observe(
        audit::observe(
            audit::observe(
                audit::observe(
                    audit::observe(
                        audit::observe(
                            reqwest::Client::builder()
                                .redirect(reqwest::redirect::Policy::none())
                                .build()
                                .map_err(|e| format!("could not create update client: {e}")),
                            "updates",
                            "stage",
                            file!(),
                            line!(),
                        ),
                        "updates",
                        "stage",
                        file!(),
                        line!(),
                    )?
                    .get(&manifest.appimage_url)
                    .send()
                    .await
                    .map_err(|e| format!("could not download update: {e}")),
                    "updates",
                    "stage",
                    file!(),
                    line!(),
                ),
                "updates",
                "stage",
                file!(),
                line!(),
            )?
            .error_for_status()
            .map_err(|e| format!("update download returned an HTTP error: {e}")),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    let dir = data_dir.join("updates");
    audit::observe(
        audit::observe(
            tokio::fs::create_dir_all(&dir)
                .await
                .map_err(|e| format!("could not create update staging directory: {e}")),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    let name = format!("brossh-{}.AppImage", manifest.version);
    let final_path = dir.join(&name);
    let temp_path = dir.join(format!(".{name}.part"));
    let mut file = audit::observe(
        audit::observe(
            tokio::fs::File::create(&temp_path)
                .await
                .map_err(|e| format!("could not create update staging file: {e}")),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    let mut stream = response.bytes_stream();
    let mut hash = Sha256::new();
    let mut size = 0_u64;
    use tokio::io::AsyncWriteExt;
    while let Some(chunk) = stream.next().await {
        let chunk = match audit::observe(chunk, "updates", "stage", file!(), line!()) {
            Ok(chunk) => chunk,
            Err(e) => {
                let _ = tokio::fs::remove_file(&temp_path).await;
                return audit::observe(
                    Err(format!("update download stopped: {e}")),
                    "updates",
                    "stage",
                    file!(),
                    line!(),
                );
            }
        };
        size += chunk.len() as u64;
        if size > manifest.size {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return audit::observe(
                Err("download is larger than the manifest size".into()),
                "updates",
                "stage",
                file!(),
                line!(),
            );
        }
        hash.update(&chunk);
        if let Err(e) = audit::observe(
            file.write_all(&chunk).await,
            "updates",
            "stage",
            file!(),
            line!(),
        ) {
            let _ = tokio::fs::remove_file(&temp_path).await;
            return audit::observe(
                Err(format!("could not write staged update: {e}")),
                "updates",
                "stage",
                file!(),
                line!(),
            );
        }
    }
    audit::observe(
        audit::observe(
            file.sync_all()
                .await
                .map_err(|e| format!("could not flush staged update: {e}")),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    drop(file);
    let actual = hex::encode(hash.finalize());
    if let Err(reason) = audit::observe(
        verify(size, manifest.size, &actual, &manifest.sha256),
        "updates",
        "stage",
        file!(),
        line!(),
    ) {
        let _ = tokio::fs::remove_file(&temp_path).await;
        return audit::observe(Err(reason), "updates", "stage", file!(), line!());
    }
    audit::observe(
        audit::observe(
            tokio::fs::rename(&temp_path, &final_path)
                .await
                .map_err(|e| format!("could not publish verified update: {e}")),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    let result = brossh_control::api::UpdateDownloadInfo {
        staged_path: final_path.display().to_string(),
        version: manifest.version,
        size,
        sha256: actual,
    };
    let mut cache: Cache = audit::observe(
        audit::observe(
            serde_json::from_slice(&audit::observe(
                audit::observe(
                    tokio::fs::read(path).await.map_err(|e| e.to_string()),
                    "updates",
                    "stage",
                    file!(),
                    line!(),
                ),
                "updates",
                "stage",
                file!(),
                line!(),
            )?)
            .map_err(|e| e.to_string()),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    cache.info.staged_path = Some(result.staged_path.clone());
    let bytes = audit::observe(
        audit::observe(
            serde_json::to_vec(&cache).map_err(|e| e.to_string()),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    let temp_cache = path.with_extension("tmp");
    audit::observe(
        audit::observe(
            tokio::fs::write(&temp_cache, bytes)
                .await
                .map_err(|e| e.to_string()),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    audit::observe(
        audit::observe(
            tokio::fs::rename(temp_cache, path)
                .await
                .map_err(|e| e.to_string()),
            "updates",
            "stage",
            file!(),
            line!(),
        ),
        "updates",
        "stage",
        file!(),
        line!(),
    )?;
    audit::observe(Ok(result), "updates", "stage", file!(), line!())
}

fn store(path: &Path, cache: Cache) -> brossh_control::api::UpdateCheckInfo {
    let previous = cache.info.clone();
    let write = (|| -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            audit::observe(
                std::fs::create_dir_all(parent),
                "updates",
                "store",
                file!(),
                line!(),
            )?;
        }
        let bytes = audit::observe(
            audit::observe(
                serde_json::to_vec(&cache).map_err(std::io::Error::other),
                "updates",
                "store",
                file!(),
                line!(),
            ),
            "updates",
            "store",
            file!(),
            line!(),
        )?;
        let temp = path.with_extension("tmp");
        audit::observe(
            std::fs::write(&temp, bytes),
            "updates",
            "store",
            file!(),
            line!(),
        )?;
        std::fs::rename(temp, path)
    })();
    if let Err(error) = audit::observe(write, "updates", "store", file!(), line!()) {
        return info(
            previous.checked_at.clone(),
            "failed",
            &previous.current_version,
            None,
            None,
            None,
            Some(format!("could not save update check: {error}")),
        );
    }
    previous
}

fn info(
    checked_at: String,
    status: &str,
    current_version: &str,
    latest_version: Option<String>,
    size: Option<u64>,
    changelog_url: Option<String>,
    reason: Option<String>,
) -> brossh_control::api::UpdateCheckInfo {
    brossh_control::api::UpdateCheckInfo {
        checked_at,
        status: status.into(),
        current_version: current_version.into(),
        latest_version,
        size,
        changelog_url,
        reason,
        staged_path: None,
    }
}
fn version(s: &str) -> Result<semver::Version, String> {
    audit::observe(
        audit::observe(
            semver::Version::parse(s)
                .map_err(|_| format!("invalid version '{s}' in update metadata")),
            "updates",
            "version",
            file!(),
            line!(),
        ),
        "updates",
        "version",
        file!(),
        line!(),
    )
}
fn require_https(s: &str) -> Result<(), String> {
    let url = audit::observe(
        audit::observe(
            reqwest::Url::parse(s).map_err(|_| "update URL is not a valid URL".to_string()),
            "updates",
            "require_https",
            file!(),
            line!(),
        ),
        "updates",
        "require_https",
        file!(),
        line!(),
    )?;
    if url.scheme() != "https" {
        return audit::observe(
            Err("update URLs must use HTTPS".into()),
            "updates",
            "require_https",
            file!(),
            line!(),
        );
    }
    audit::observe(Ok(()), "updates", "require_https", file!(), line!())
}
fn validate(m: &Manifest) -> Result<(), String> {
    audit::observe(version(&m.version), "updates", "validate", file!(), line!())?;
    audit::observe(
        require_https(&m.appimage_url),
        "updates",
        "validate",
        file!(),
        line!(),
    )?;
    if let Some(url) = &m.changelog_url {
        audit::observe(require_https(url), "updates", "validate", file!(), line!())?;
    }
    if m.size == 0 || m.size > 2_000_000_000 {
        return audit::observe(
            Err("manifest update size is outside the allowed range".into()),
            "updates",
            "validate",
            file!(),
            line!(),
        );
    }
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return audit::observe(
            Err("manifest sha256 must contain 64 hexadecimal characters".into()),
            "updates",
            "validate",
            file!(),
            line!(),
        );
    }
    audit::observe(Ok(()), "updates", "validate", file!(), line!())
}

fn verify(
    size: u64,
    expected_size: u64,
    actual_hash: &str,
    expected_hash: &str,
) -> Result<(), String> {
    if size != expected_size || !actual_hash.eq_ignore_ascii_case(expected_hash) {
        return audit::observe(Err(format!(
            "download verification failed (expected {expected_size} bytes and sha256 {expected_hash}, received {size} bytes and sha256 {actual_hash})"
        )), "updates", "verify", file!(), line!());
    }
    audit::observe(Ok(()), "updates", "verify", file!(), line!())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifests_compare_against_the_running_version() {
        assert!(version("0.2.0").unwrap() > version("0.1.0").unwrap());
        assert!(version("0.1.0").unwrap() == version("0.1.0").unwrap());
        assert!(version("0.0.9").unwrap() < version("0.1.0").unwrap());
    }

    #[test]
    fn rejects_non_https_and_bad_hashes() {
        assert!(require_https("http://updates.example/manifest.json").is_err());
        assert!(validate(&Manifest {
            version: "1.0.0".into(),
            changelog_url: None,
            appimage_url: "https://example.org/app.AppImage".into(),
            sha256: "nope".into(),
            size: 4
        })
        .is_err());
    }

    #[test]
    fn manifest_versions_report_update_available_or_current() {
        let current = version("0.1.0").unwrap();
        for (candidate, expected) in [
            ("0.2.0", "available"),
            ("0.1.0", "up_to_date"),
            ("0.0.9", "up_to_date"),
        ] {
            let status = if version(candidate).unwrap() > current {
                "available"
            } else {
                "up_to_date"
            };
            assert_eq!(status, expected);
        }
    }

    #[test]
    fn truncated_download_does_not_pass_integrity_check() {
        let bytes = b"complete appimage";
        let hash = hex::encode(Sha256::digest(bytes));
        assert!(verify((bytes.len() - 2) as u64, bytes.len() as u64, &hash, &hash).is_err());
        assert!(verify(
            bytes.len() as u64,
            bytes.len() as u64,
            "0".repeat(64).as_str(),
            &hash
        )
        .is_err());
    }

    #[tokio::test]
    async fn unreachable_feed_replaces_any_previous_up_to_date_claim() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("updates.json");
        let prior = Cache {
            info: info(
                "earlier".into(),
                "up_to_date",
                "0.1.0",
                Some("0.1.0".into()),
                None,
                None,
                None,
            ),
            manifest: None,
        };
        std::fs::write(&path, serde_json::to_vec(&prior).unwrap()).unwrap();
        let result = check(&path, "https://127.0.0.1:1/manifest.json", "0.1.0").await;
        assert_eq!(result.status, "failed");
        assert!(result
            .reason
            .as_deref()
            .is_some_and(|s| s.contains("could not fetch")));
        assert_eq!(cached(&path).unwrap().status, "failed");
    }
}
