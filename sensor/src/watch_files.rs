//! The source `file`: the files an order names, looked at every few seconds, and what changed about each.
//!
//! `beat-sensor watch` does the looking, as root and outside the watcher's sandbox (watch_unit.rs): the watcher sees
//! almost no files, and seeing these would mean seeing their directories. It asks for metadata only. **No file is ever
//! opened**, so a key or a password file can be watched too. What goes to the watcher is a path the order named and one
//! word from a closed list.
//!
//! Looking again, and not inotify: a network file system does not tell a client what another one changed, and most
//! programs replace a file by renaming a new one over it, which a watch on the old one misses.
//!
//! Each file has a thread of its own, because a look at a dead network mount can last for ever: the others go on, and
//! that file is reported as `unseen`.

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// Judgement: soon enough to order a change before what it causes, and a few hundred system calls at most.
const EVERY: Duration = Duration::from_secs(10);
/// A file nobody has managed to look at for this long is `unseen`.
const STUCK: Duration = Duration::from_secs(45);

/// What one look found.
#[derive(Clone, Debug, PartialEq)]
enum Look {
    There(Meta),
    Absent,
    /// It cannot say: no permission on a network mount, an I/O error.
    Unseen,
}

/// What is compared. Not the device: it changes when a network file system is mounted again.
#[derive(Clone, Debug, PartialEq)]
struct Meta {
    /// Where the path leads once every link on the way is followed.
    real: PathBuf,
    dir: bool,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    access: (u32, u32, u32),
}

fn look(path: &Path) -> Look {
    match std::fs::canonicalize(path).and_then(|real| std::fs::metadata(&real).map(|m| (real, m))) {
        Ok((real, m)) => Look::There(Meta { real, dir: m.is_dir(), inode: m.ino(), size: m.size(),
                                            modified: (m.mtime(), m.mtime_nsec()), access: (m.mode(), m.uid(), m.gid()) }),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => Look::Absent,
        Err(_) => Look::Unseen,
    }
}

/// What happened between two looks that both saw, in one word (docs/guide/watching.md).
fn change(before: &Look, after: &Look) -> Option<&'static str> {
    let (a, b) = match (before, after) {
        (Look::There(a), Look::There(b)) => (a, b),
        (Look::Absent, Look::There(_)) => return Some("created"),
        (Look::There(_), Look::Absent) => return Some("removed"),
        _ => return None,
    };
    if a.real != b.real {
        Some("relinked")
    } else if a.dir && b.dir && a.inode == b.inode {
        // A directory's own size and time move only when an entry comes, goes or is renamed.
        if a.modified != b.modified { Some("entries") } else { (a.access != b.access).then_some("access") }
    } else if (a.dir, a.inode, a.size, a.modified) != (b.dir, b.inode, b.size, b.modified) {
        Some("written")
    } else {
        (a.access != b.access).then_some("access")
    }
}

/// One file's story: the last look that saw, and whether it can be seen now.
struct File {
    path: String,
    known: Option<Look>,
    unseen: bool,
    looked: Instant,
}

impl File {
    fn new(path: String) -> Self {
        File { path, known: None, unseen: false, looked: Instant::now() }
    }

    fn took(&mut self, now: Look) -> Option<&'static str> {
        self.looked = Instant::now();
        if now == Look::Unseen {
            return self.lost();
        }
        let back = std::mem::take(&mut self.unseen).then_some("seen");
        let changed = self.known.as_ref().and_then(|before| change(before, &now));
        self.known = Some(now);
        changed.or(back)
    }

    /// Said once, until it is seen again.
    fn lost(&mut self) -> Option<&'static str> {
        (!std::mem::replace(&mut self.unseen, true)).then_some("unseen")
    }
}

/// Looks at `paths` until `to` closes, and writes a line for each change: `{"path", "change"}`.
pub async fn watch(paths: Vec<String>, mut to: impl AsyncWrite + Unpin) -> std::io::Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut files: Vec<File> = paths.into_iter().map(File::new).collect();
    for (i, f) in files.iter().enumerate() {
        let (path, tx) = (PathBuf::from(&f.path), tx.clone());
        // Not tokio's: the runtime waits for its blocking threads at the end, and one may be stuck.
        std::thread::Builder::new().name("beat-look".into()).stack_size(128 << 10).spawn(move || {
            while tx.send((i, look(&path))).is_ok() {
                std::thread::sleep(EVERY);
            }
        })?;
    }
    let mut check = tokio::time::interval(EVERY);
    loop {
        let mut said = Vec::new();
        tokio::select! {
            Some((i, now)) = rx.recv() => said.extend(files[i].took(now).map(|c| (i, c))),
            _ = check.tick() => said.extend(files.iter_mut().enumerate()
                .filter(|(_, f)| f.looked.elapsed() > STUCK).filter_map(|(i, f)| f.lost().map(|c| (i, c)))),
        }
        for (i, change) in said {
            to.write_all(format!("{}\n", serde_json::json!({"path": files[i].path, "change": change})).as_bytes()).await?;
            to.flush().await?;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn each_kind_of_change_has_its_word() {
        let dir = std::env::temp_dir().join(format!("beat-watch-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for d in ["1.8.0", "1.9.0", "conf.d"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        let at = |p: &str| dir.join(p);
        std::fs::write(at("app.conf"), "a = 1\n").unwrap();
        symlink("1.8.0", at("current")).unwrap();
        let mut conf = File::new(at("app.conf").display().to_string());
        let mut link = File::new(at("current").display().to_string());
        let mut parts = File::new(at("conf.d").display().to_string());
        let go = |f: &mut File| { let p = PathBuf::from(&f.path); f.took(look(&p)) };
        for f in [&mut conf, &mut link, &mut parts] {
            assert_eq!(go(f), None, "the first look only learns");
            assert_eq!(go(f), None);
        }
        std::fs::write(at("app.conf"), "a = 22\n").unwrap();
        assert_eq!(go(&mut conf), Some("written"));
        // Replaced by a rename, with the same size: what an editor or a package upgrade does.
        std::fs::write(at("new"), "a = 33\n").unwrap();
        std::fs::rename(at("new"), at("app.conf")).unwrap();
        assert_eq!(go(&mut conf), Some("written"));
        std::fs::set_permissions(at("app.conf"), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(go(&mut conf), Some("access"));
        std::fs::remove_file(at("app.conf")).unwrap();
        assert_eq!(go(&mut conf), Some("removed"));
        assert_eq!(go(&mut conf), None);
        std::fs::write(at("app.conf"), "a = 1\n").unwrap();
        assert_eq!(go(&mut conf), Some("created"));

        symlink("1.9.0", at("next")).unwrap();
        std::fs::rename(at("next"), at("current")).unwrap();
        assert_eq!(go(&mut link), Some("relinked"));
        assert_eq!(go(&mut link), None);

        std::fs::write(at("conf.d/x.conf"), "").unwrap();
        assert_eq!(go(&mut parts), Some("entries"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_that_cannot_be_seen_says_so_once() {
        let there = |inode| Look::There(Meta { real: "/x".into(), dir: false, inode, size: 1, modified: (1, 0), access: (0, 0, 0) });
        let mut f = File::new("/x".into());
        assert_eq!(f.took(Look::Unseen), Some("unseen"), "from the start too: it is not being watched");
        assert_eq!(f.took(Look::Unseen), None);
        assert_eq!(f.took(there(1)), Some("seen"));
        assert_eq!(f.lost(), Some("unseen"));
        assert_eq!(f.took(there(2)), Some("written"), "what changed meanwhile is not lost");
        assert_eq!(f.took(there(2)), None);
    }
}
