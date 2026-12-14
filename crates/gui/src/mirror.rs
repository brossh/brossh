









use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use brossh_control::api::SftpMirrorInfo;
use brossh_control::TransferDirection;
use ssh_transport::{EntryKind, SftpClient};


#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Node {
    pub dir: bool,
    pub size: u64,
    
    pub mtime: Option<u64>,
}

pub type Tree = BTreeMap<String, Node>;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub create_dirs: Vec<String>,
    pub copy: Vec<String>,
    
    pub delete: Vec<String>,
    pub skipped: Vec<String>,
    pub unchanged: u64,
}

fn under(path: &str, dir: &str) -> bool {
    path.len() > dir.len() && path.starts_with(dir) && path.as_bytes()[dir.len()] == b'/'
}


pub fn plan(src: &Tree, dst: &Tree, delete_extra: bool) -> Plan {
    let mut p = Plan::default();
    
    let mut blocked: Vec<String> = Vec::new();
    for (path, s) in src {
        if blocked.iter().any(|b| under(path, b)) {
            continue;
        }
        match (s.dir, dst.get(path)) {
            (true, None) => p.create_dirs.push(path.clone()),
            (true, Some(d)) if d.dir => {}
            (false, None) => p.copy.push(path.clone()),
            (false, Some(d)) if !d.dir => {
                if d.size == s.size && d.mtime == s.mtime && s.mtime.is_some() {
                    p.unchanged += 1;
                } else {
                    p.copy.push(path.clone());
                }
            }
            _ => {
                let (want, have) = if s.dir {
                    ("folder", "file")
                } else {
                    ("file", "folder")
                };
                p.skipped
                    .push(format!("{path}: a {want} in the source, a {have} here"));
                blocked.push(path.clone());
            }
        }
    }
    if delete_extra {
        let mut extra: Vec<_> = dst
            .keys()
            .filter(|k| !src.contains_key(*k) && !blocked.iter().any(|b| under(k, b)))
            .cloned()
            .collect();
        extra.sort_by(|a, b| b.cmp(a));
        p.delete = extra;
    }
    p
}

fn local_join(root: &Path, rel: &str) -> PathBuf {
    rel.split('/')
        .fold(root.to_path_buf(), |p, part| p.join(part))
}

fn remote_join(root: &str, rel: &str) -> String {
    ssh_transport::sftp::join_remote(root, rel)
}


pub fn walk_local(root: &Path, skipped: &mut Vec<String>) -> Result<Tree, String> {
    let mut tree = Tree::new();
    if !root.exists() {
        return Ok(tree);
    }
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let dir = if rel.is_empty() {
            root.to_path_buf()
        } else {
            local_join(root, &rel)
        };
        let rd = audit::observe(
            audit::observe(
                std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display())),
                "gui",
                "walk_local",
                file!(),
                line!(),
            ),
            "gui",
            "walk_local",
            file!(),
            line!(),
        )?;
        for ent in rd {
            let ent = audit::observe(
                audit::observe(
                    ent.map_err(|e| format!("{}: {e}", dir.display())),
                    "gui",
                    "walk_local",
                    file!(),
                    line!(),
                ),
                "gui",
                "walk_local",
                file!(),
                line!(),
            )?;
            let name = ent.file_name().to_string_lossy().into_owned();
            let path = if rel.is_empty() {
                name
            } else {
                format!("{rel}/{name}")
            };
            let meta = audit::observe(
                audit::observe(
                    std::fs::symlink_metadata(ent.path())
                        .map_err(|e| format!("{}: {e}", ent.path().display())),
                    "gui",
                    "walk_local",
                    file!(),
                    line!(),
                ),
                "gui",
                "walk_local",
                file!(),
                line!(),
            )?;
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs());
            if meta.is_dir() {
                tree.insert(
                    path.clone(),
                    Node {
                        dir: true,
                        size: 0,
                        mtime,
                    },
                );
                stack.push(path);
            } else if meta.is_file() {
                tree.insert(
                    path,
                    Node {
                        dir: false,
                        size: meta.len(),
                        mtime,
                    },
                );
            } else {
                skipped.push(format!("{path}: not a regular file or folder"));
            }
        }
    }
    audit::observe(Ok(tree), "gui", "walk_local", file!(), line!())
}


pub async fn walk_remote(
    sftp: &SftpClient,
    root: &str,
    skipped: &mut Vec<String>,
) -> Result<Tree, String> {
    let mut tree = Tree::new();
    if !audit::observe(
        audit::observe(
            sftp.exists(root).await.map_err(|e| e.to_string()),
            "gui",
            "walk_remote",
            file!(),
            line!(),
        ),
        "gui",
        "walk_remote",
        file!(),
        line!(),
    )? {
        return Ok(tree);
    }
    let mut stack = vec![String::new()];
    while let Some(rel) = stack.pop() {
        let dir = if rel.is_empty() {
            root.to_string()
        } else {
            remote_join(root, &rel)
        };
        for e in audit::observe(
            audit::observe(
                sftp.list_dir(&dir).await.map_err(|e| e.to_string()),
                "gui",
                "walk_remote",
                file!(),
                line!(),
            ),
            "gui",
            "walk_remote",
            file!(),
            line!(),
        )? {
            let path = if rel.is_empty() {
                e.name.clone()
            } else {
                format!("{rel}/{}", e.name)
            };
            let mtime = e.stat.modified.map(u64::from);
            match e.stat.kind {
                EntryKind::Directory => {
                    tree.insert(
                        path.clone(),
                        Node {
                            dir: true,
                            size: 0,
                            mtime,
                        },
                    );
                    stack.push(path);
                }
                EntryKind::File => {
                    tree.insert(
                        path,
                        Node {
                            dir: false,
                            size: e.stat.size,
                            mtime,
                        },
                    );
                }
                _ => skipped.push(format!("{path}: not a regular file or folder")),
            }
        }
    }
    audit::observe(Ok(tree), "gui", "walk_remote", file!(), line!())
}


pub async fn mirror(
    sftp: &SftpClient,
    direction: TransferDirection,
    local: &Path,
    remote: &str,
    delete_extra: bool,
    dry_run: bool,
) -> Result<SftpMirrorInfo, String> {
    let upload = direction == TransferDirection::Upload;
    let source_exists = if upload {
        local.is_dir()
    } else {
        audit::observe(
            audit::observe(
                sftp.exists(remote).await.map_err(|e| e.to_string()),
                "gui",
                "mirror",
                file!(),
                line!(),
            ),
            "gui",
            "mirror",
            file!(),
            line!(),
        )?
    };
    if !source_exists {
        let source = if upload {
            local.display().to_string()
        } else {
            remote.to_string()
        };
        return audit::observe(
            Err(format!("the source folder {source} does not exist")),
            "gui",
            "mirror",
            file!(),
            line!(),
        );
    }
    let mut skipped = Vec::new();
    let local_tree = audit::observe(
        walk_local(local, &mut skipped),
        "gui",
        "mirror",
        file!(),
        line!(),
    )?;
    let remote_tree = audit::observe(
        walk_remote(sftp, remote, &mut skipped).await,
        "gui",
        "mirror",
        file!(),
        line!(),
    )?;
    let (src, dst) = if upload {
        (&local_tree, &remote_tree)
    } else {
        (&remote_tree, &local_tree)
    };
    let mut p = plan(src, dst, delete_extra);
    p.skipped.splice(0..0, skipped);
    if !dry_run {
        let err = |what: &str, path: &str, e: String| format!("{what} {path}: {e}");
        
        if upload {
            if !audit::observe(
                audit::observe(
                    sftp.exists(remote).await.map_err(|e| e.to_string()),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                ),
                "gui",
                "mirror",
                file!(),
                line!(),
            )? {
                audit::observe(
                    audit::observe(
                        sftp.create_dir(remote)
                            .await
                            .map_err(|e| err("create", remote, e.to_string())),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                )?;
            }
        } else {
            audit::observe(
                audit::observe(
                    std::fs::create_dir_all(local)
                        .map_err(|e| err("create", &local.display().to_string(), e.to_string())),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                ),
                "gui",
                "mirror",
                file!(),
                line!(),
            )?;
        }
        for d in &p.create_dirs {
            if upload {
                let r = remote_join(remote, d);
                audit::observe(
                    audit::observe(
                        sftp.create_dir(&r)
                            .await
                            .map_err(|e| err("create", &r, e.to_string())),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                )?;
            } else {
                let l = local_join(local, d);
                audit::observe(
                    audit::observe(
                        std::fs::create_dir(&l)
                            .map_err(|e| err("create", &l.display().to_string(), e.to_string())),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                )?;
            }
        }
        for f in &p.copy {
            let (l, r) = (local_join(local, f), remote_join(remote, f));
            let mtime = src.get(f).and_then(|n| n.mtime);
            if upload {
                audit::observe(
                    audit::observe(
                        sftp.upload(&l, &r, &mut |_, _| {})
                            .await
                            .map_err(|e| err("upload", &r, e.to_string())),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                )?;
                if let Some(t) = mtime.and_then(|t| u32::try_from(t).ok()) {
                    audit::observe(
                        audit::observe(
                            sftp.set_modified(&r, t)
                                .await
                                .map_err(|e| err("set time of", &r, e.to_string())),
                            "gui",
                            "mirror",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    )?;
                }
            } else {
                audit::observe(
                    audit::observe(
                        sftp.download(&r, &l, &mut |_, _| {})
                            .await
                            .map_err(|e| err("download", &r, e.to_string())),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                )?;
                if let Some(t) = mtime {
                    let when = UNIX_EPOCH + Duration::from_secs(t);
                    audit::observe(
                        audit::observe(
                            std::fs::File::options()
                                .write(true)
                                .open(&l)
                                .and_then(|f| {
                                    f.set_times(
                                        std::fs::FileTimes::new()
                                            .set_accessed(when)
                                            .set_modified(when),
                                    )
                                })
                                .map_err(|e| {
                                    err("set time of", &l.display().to_string(), e.to_string())
                                }),
                            "gui",
                            "mirror",
                            file!(),
                            line!(),
                        ),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    )?;
                }
            }
        }
        for x in &p.delete {
            let dir = dst.get(x).is_some_and(|n| n.dir);
            if upload {
                let r = remote_join(remote, x);
                let res = if dir {
                    sftp.remove_dir(&r).await
                } else {
                    sftp.remove_file(&r).await
                };
                audit::observe(
                    audit::observe(
                        res.map_err(|e| err("remove", &r, e.to_string())),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                )?;
            } else {
                let l = local_join(local, x);
                let res = if dir {
                    std::fs::remove_dir(&l)
                } else {
                    std::fs::remove_file(&l)
                };
                audit::observe(
                    audit::observe(
                        res.map_err(|e| err("remove", &l.display().to_string(), e.to_string())),
                        "gui",
                        "mirror",
                        file!(),
                        line!(),
                    ),
                    "gui",
                    "mirror",
                    file!(),
                    line!(),
                )?;
            }
        }
    }
    audit::observe(
        Ok(SftpMirrorInfo {
            direction,
            local_path: local.display().to_string(),
            remote_path: remote.to_string(),
            dry_run,
            created_folders: p.create_dirs,
            copied: p.copy,
            deleted: p.delete,
            skipped: p.skipped,
            unchanged: p.unchanged,
        }),
        "gui",
        "mirror",
        file!(),
        line!(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(entries: &[(&str, bool, u64, u64)]) -> Tree {
        entries
            .iter()
            .map(|&(p, dir, size, t)| {
                (
                    p.to_string(),
                    Node {
                        dir,
                        size,
                        mtime: Some(t),
                    },
                )
            })
            .collect()
    }

    #[test]
    fn plan_copies_what_differs_and_deletes_only_when_asked() {
        let src = tree(&[
            ("a.txt", false, 3, 10),
            ("same.txt", false, 5, 20),
            ("newer.txt", false, 5, 30),
            ("sub", true, 0, 1),
            ("sub/b.txt", false, 1, 1),
            ("clash", true, 0, 1),
            ("clash/c.txt", false, 1, 1),
        ]);
        let dst = tree(&[
            ("same.txt", false, 5, 20),
            ("newer.txt", false, 5, 29),
            ("clash", false, 9, 1),
            ("old", true, 0, 1),
            ("old/x.txt", false, 1, 1),
        ]);
        let p = plan(&src, &dst, false);
        assert_eq!(p.create_dirs, ["sub"]);
        assert_eq!(p.copy, ["a.txt", "newer.txt", "sub/b.txt"]);
        assert_eq!(p.unchanged, 1);
        assert!(p.delete.is_empty());
        assert_eq!(p.skipped.len(), 1, "{:?}", p.skipped);
        assert!(p.skipped[0].starts_with("clash:"));

        let p = plan(&src, &dst, true);
        assert_eq!(
            p.delete,
            ["old/x.txt", "old"],
            "deepest first; the clash is kept"
        );
    }

    #[test]
    fn a_file_without_a_time_is_always_copied() {
        let mut src = tree(&[("a", false, 1, 0)]);
        src.get_mut("a").expect("a").mtime = None;
        let mut dst = src.clone();
        dst.get_mut("a").expect("a").mtime = None;
        assert_eq!(plan(&src, &dst, false).copy, ["a"]);
    }

    #[test]
    fn local_walk_lists_files_and_folders_and_skips_links() {
        let root = tempfile::tempdir().expect("root");
        std::fs::create_dir(root.path().join("d")).expect("d");
        std::fs::write(root.path().join("d/f"), b"xy").expect("f");
        std::os::unix::fs::symlink("d/f", root.path().join("link")).expect("link");
        let mut skipped = Vec::new();
        let t = walk_local(root.path(), &mut skipped).expect("walk");
        assert_eq!(t.keys().collect::<Vec<_>>(), ["d", "d/f"]);
        assert_eq!(t["d/f"].size, 2);
        assert_eq!(skipped.len(), 1);
        assert!(walk_local(&root.path().join("missing"), &mut skipped)
            .expect("missing")
            .is_empty());
    }
}
