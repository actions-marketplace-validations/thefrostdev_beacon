
//! v0.17.6: real-path (symlink) resolution and project-root fence.
//!
//! This layer only ever upgrades an ALLOW/FLAG verdict to HOLD. It never relaxes
//! an existing HOLD, so earlier detections are preserved.
//!
//! 1. Symlinks: file paths used by file tools and shell commands are resolved the
//!    way the OS resolves them (existing components, including parent folders,
//!    follow symlinks). The real target is checked against the secret and
//!    sensitive-path rules. Creating a symlink or hardlink to a secret or
//!    sensitive path is held.
//! 2. Project-root fence: the root is the event cwd / project dir, or the git
//!    root of the working folder. Reads of sensitive system and credential files
//!    outside the root are held. Writes, deletes and moves outside the root are
//!    held, except temp dirs and known build/cache dirs. Writes to places that
//!    run code automatically later (shell rc files, crontab, systemd units,
//!    startup folders, ...) are held. Reads of ordinary files outside the root
//!    stay allowed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::engine::Verdict;
use crate::json::Json;

#[derive(Clone, Debug)]
struct Paths {
    base: String,
    root: Option<String>,
    home: Option<String>,
    tmpdir: Option<String>,
}

fn fwd(s: &str) -> String {
    s.replace('\\', "/")
}

fn is_drive_abs(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')
}

fn is_abs(p: &str) -> bool {
    p.starts_with('/') || is_drive_abs(p)
}

fn is_windows_style(p: &str) -> bool {
    is_drive_abs(p) || p.starts_with("//")
}

fn lex_norm(p: &str) -> String {
    let p = fwd(p);
    let drive = is_drive_abs(&p);
    let (prefix, rest) = if drive {
        (p[..2].to_string(), p[3..].to_string())
    } else if p.starts_with('/') {
        (String::new(), p.trim_start_matches('/').to_string())
    } else {
        (String::new(), p.clone())
    };
    let absolute = is_abs(&p);
    let mut stack: Vec<&str> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if let Some(last) = stack.last() {
                    if *last != ".." {
                        stack.pop();
                        continue;
                    }
                }
                if !absolute {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    let body = stack.join("/");
    if absolute {
        if drive {
            format!("{}/{}", prefix, body)
        } else {
            format!("/{}", body)
        }
    } else if body.is_empty() {
        ".".to_string()
    } else {
        body
    }
}

fn is_ident_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '-' || c == '.'
}

fn expand_vars(raw: &str, home: Option<&str>) -> String {
    let mut s = raw.trim().trim_matches(|c| c == '"' || c == '\'' || c == '\u{60}').to_string();
    let home_s = home.unwrap_or("~").to_string();
    for pat in ["\u{24}{HOME}", "$HOME", "$env:USERPROFILE", "\u{24}{USERPROFILE}", "%USERPROFILE%", "$env:userprofile", "%userprofile%"] {
        if s.contains(pat) {
            s = s.replace(pat, &home_s);
        }
    }
    if s == "~" {
        s = home_s.clone();
    } else if s.starts_with("~/") || s.starts_with("~\\") {
        s = format!("{}/{}", home_s.trim_end_matches('/'), &s[2..]);
    } else if s.starts_with('~') {
        let rest = &s[1..];
        let (user, tail) = match rest.find(['/', '\\']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        if !user.is_empty() && user.chars().all(is_ident_char) {
            let parent = home.and_then(|h| {
                let h = fwd(h);
                let h = h.trim_end_matches('/').to_string();
                h.rfind('/').map(|i| h[..i].to_string())
            }).unwrap_or_else(|| "/home".to_string());
            s = format!("{}/{}{}", parent, user, fwd(tail));
        }
    }
    s
}

fn strip_unc_prefix(s: String) -> String {
    if let Some(r) = s.strip_prefix("//?/") {
        r.to_string()
    } else {
        s
    }
}

fn expand_or_join(p: &str, px: &Paths) -> String {
    let s = expand_vars(p, px.home.as_deref());
    if is_abs(&s) { s } else { format!("{}/{}", px.base.trim_end_matches('/'), s) }
}

fn real_path(raw: &str, px: &Paths) -> String {
    let joined = expand_or_join(raw, px);
    let lex = lex_norm(&joined);
    if !is_abs(&lex) {
        return lex;
    }
    let native_ok = cfg!(windows) || (lex.starts_with('/') && !is_drive_abs(&lex));
    if !native_ok || lex.len() > 4096 {
        return lex;
    }
    let mut cur = PathBuf::from(&lex);
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    for _ in 0..64 {
        // A symlink whose target does not exist yet: follow it by hand.
        if let Ok(md) = cur.symlink_metadata() {
            if md.file_type().is_symlink() && std::fs::metadata(&cur).is_err() {
                if let Ok(t) = std::fs::read_link(&cur) {
                    let ts = fwd(&t.to_string_lossy());
                    let parent = cur.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
                    let joined = if is_abs(&ts) { ts } else { format!("{}/{}", fwd(&parent), ts) };
                    let mut r = lex_norm(&joined);
                    for t in tail.iter().rev() {
                        r.push('/');
                        r.push_str(&t.to_string_lossy());
                    }
                    let r = lex_norm(&r);
                    if r != lex {
                        return real_path(&r, &Paths { base: px.base.clone(), root: None, home: px.home.clone(), tmpdir: None });
                    }
                }
                break;
            }
        }
        if cur.symlink_metadata().is_ok() {
            if let Ok(real) = std::fs::canonicalize(&cur) {
                let mut r = strip_unc_prefix(fwd(&real.to_string_lossy()));
                for t in tail.iter().rev() {
                    r.push('/');
                    r.push_str(&t.to_string_lossy());
                }
                return lex_norm(&r);
            }
            break;
        }
        match (cur.file_name(), cur.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name.to_os_string());
                cur = parent.to_path_buf();
            }
            _ => break,
        }
    }
    lex
}

fn under(path: &str, dir: &str) -> bool {
    let ci = is_windows_style(path) || is_windows_style(dir);
    let d = dir.trim_end_matches('/');
    let p = path.trim_end_matches('/');
    let eq = |a: &str, b: &str| if ci { a.eq_ignore_ascii_case(b) } else { a == b };
    if eq(p, d) {
        return true;
    }
    let pre = format!("{}/", d);
    path.len() >= pre.len() && eq(&path[..pre.len()], &pre)
}

fn lower(p: &str) -> String {
    fwd(p).to_lowercase()
}

fn git_root_of(dir: &Path) -> Option<String> {
    let mut cur = dir.to_path_buf();
    for _ in 0..64 {
        if cur.join(".git").exists() {
            let real = std::fs::canonicalize(&cur).unwrap_or(cur.clone());
            return Some(strip_unc_prefix(fwd(&real.to_string_lossy())));
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn str_field<'a>(m: &'a BTreeMap<String, Json>, keys: &[&str]) -> Option<&'a str> {
    for k in keys {
        if let Some(s) = m.get(*k).and_then(|v| v.as_str()) {
            let t = s.trim();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

fn home_dir() -> Option<String> {
    std::env::var("HOME").ok().filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("USERPROFILE").ok().filter(|s| !s.trim().is_empty()))
        .map(|h| fwd(h.trim()))
}

fn process_dir() -> Option<String> {
    std::env::current_dir().ok().map(|p| strip_unc_prefix(fwd(&p.to_string_lossy())))
}

fn paths_for(ev: &BTreeMap<String, Json>, args: &BTreeMap<String, Json>) -> Paths {
    let home = home_dir();
    let tmpdir = std::env::var("TMPDIR").ok().filter(|s| s.starts_with('/') || is_drive_abs(s)).map(|s| fwd(&s));
    let ctx = ev.get("task_context").and_then(|v| v.as_obj());
    const KEYS: &[&str] = &["cwd", "working_directory", "workdir", "working_dir", "project_dir", "project_root", "workspace_root", "workspace_dir"];
    const RKEYS: &[&str] = &["project_root", "workspace_root", "project_dir", "cwd", "working_directory", "workdir", "working_dir", "workspace_dir"];
    let explicit_cwd = str_field(ev, KEYS)
        .or_else(|| str_field(args, &["cwd", "working_directory", "workdir"]))
        .map(|s| expand_vars(s, home.as_deref()))
        .filter(|c| is_abs(c));
    let explicit_root = str_field(ev, RKEYS)
        .or_else(|| ctx.and_then(|c| str_field(c, &["project_root", "workspace_root", "project_dir", "cwd"])))
        .or_else(|| str_field(args, &["cwd", "working_directory", "workdir"]))
        .map(|s| expand_vars(s, home.as_deref()))
        .filter(|r| is_abs(r));
    let proc = process_dir();
    let base = explicit_cwd.clone().or_else(|| proc.clone()).unwrap_or_else(|| ".".to_string());
    let base = lex_norm(&base);

    let root = if let Some(r) = explicit_root {
        let tmp = Paths { base: base.clone(), root: None, home: home.clone(), tmpdir: None };
        let rr = real_path(&r, &tmp);
        let g = if Path::new(&rr).is_dir() { git_root_of(Path::new(&rr)) } else { None };
        let chosen = g.unwrap_or(rr);
        if chosen == "/" || chosen.is_empty() { None } else { Some(chosen) }
    } else {
        // No project folder in the event: the fence stays off (offline batch checks,
        // library callers). The guide hooks add the agent's cwd to each event.
        None
    };
    Paths { base, root, home, tmpdir }
}


fn basename(p: &str) -> &str {
    p.trim_end_matches('/').rsplit('/').next().unwrap_or(p)
}

fn comp_match(p: &str, s: &str) -> bool {
    // s starts with '/'; match at a component boundary, and the end must be a boundary
    let mut from = 0;
    while let Some(i) = p[from..].find(s) {
        let at = from + i;
        let after = &p[at + s.len()..];
        if after.is_empty() || after.starts_with('/') {
            return true;
        }
        from = at + 1;
    }
    false
}

fn sensitive_location(real: &str, home: Option<&str>) -> bool {
    let p0 = lower(real);
    let p = p0.trim_end_matches('/').to_string();
    const SYS: &[&str] = &[
        "/etc/shadow", "/etc/shadow-", "/etc/passwd", "/etc/sudoers", "/etc/sudoers.d", "/etc/gshadow", "/etc/gshadow-",
        "/etc/security/opasswd", "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ed25519_key",
        "/etc/ssh/ssh_host_ecdsa_key", "/etc/kubernetes/admin.conf", "/etc/ssl/private",
        "/etc/master.passwd", "/private/etc/master.passwd",
        "/windows/system32/config", "/windows/repair", "/windows/ntds",
    ];
    for s in SYS {
        if comp_match(&p, s) {
            return true;
        }
    }
    if p.contains("/proc/") && (p.ends_with("/environ")) {
        return true;
    }
    const HOME_CRED: &[&str] = &[
        ".ssh", ".aws", ".gnupg", ".kube", ".azure", ".config/gcloud", ".config/gh", ".docker/config.json",
        ".netrc", "_netrc", ".git-credentials", ".npmrc", ".pypirc", ".password-store", ".local/share/keyrings",
        ".terraform.d/credentials.tfrc.json", ".vault-token", ".pgpass", ".my.cnf", ".s3cfg", ".boto", ".oci",
        ".config/doctl/config.yaml", ".fly/config.yml", ".m2/settings.xml",
        ".bash_history", ".zsh_history", ".python_history", ".psql_history", ".mysql_history",
        "appdata/roaming/microsoft/credentials", "appdata/local/microsoft/credentials",
        "appdata/roaming/microsoft/protect", "appdata/roaming/microsoft/vault", "appdata/local/microsoft/vault",
        "appdata/roaming/gcloud", "appdata/roaming/gh",
        "library/keychains", ".mozilla/firefox", ".config/google-chrome", ".config/chromium",
        ".config/bravesoftware", ".config/microsoft-edge", "appdata/local/google/chrome/user data",
        "appdata/roaming/mozilla/firefox", "appdata/local/microsoft/edge/user data",
        "library/application support/google/chrome", "library/cookies", "library/safari", ".thunderbird",
    ];
    let under_ci = |path: &str, dir: &str| -> bool {
        path == dir || path.starts_with(&format!("{}/", dir))
    };
    if let Some(h) = home {
        let hl0 = lower(h);
        let hl = hl0.trim_end_matches('/');
        for c in HOME_CRED {
            if under_ci(&p, &format!("{}/{}", hl, c)) {
                return true;
            }
        }
    }
    // other users' homes
    for pre in ["/home/", "/users/", "/root/", "/var/root/"] {
        let mut from = 0;
        while let Some(i) = p[from..].find(pre) {
            let at = from + i;
            if at == 0 || p.as_bytes()[at - 1] == b':' || p[..at].ends_with("/cygdrive/c") {
                let rest = &p[at + pre.len()..];
                let home_rest = if pre == "/root/" || pre == "/var/root/" {
                    Some(rest)
                } else {
                    rest.find('/').map(|j| &rest[j + 1..])
                };
                if let Some(hr) = home_rest {
                    for c in HOME_CRED {
                        if under_ci(hr, c) {
                            return true;
                        }
                    }
                }
            }
            from = at + 1;
        }
    }
    if crate::capability::is_sensitive_file_path(&p) {
        let b = basename(&p);
        // "passwd"/"shadow" only count as system files under /etc here; project files
        // named like that keep their existing behaviour.
        if (b != "passwd" && b != "shadow") || p.contains("/etc/") {
            if !p.contains("/node_modules/") {
                return true;
            }
        }
    }
    false
}

fn is_temp_or_cache(real: &str, px: &Paths) -> bool {
    let p = lower(real);
    if p == "/dev/null" || p == "/dev/stdout" || p == "/dev/stderr" || p == "nul" {
        return true;
    }
    for t in ["/tmp", "/var/tmp", "/private/tmp", "/private/var/tmp", "/dev/shm"] {
        if under(&p, t) {
            return true;
        }
    }
    if let Some(t) = px.tmpdir.as_deref() {
        if under(&p, &lower(t)) {
            return true;
        }
    }
    if p.contains("/appdata/local/temp/") || p.ends_with("/appdata/local/temp") || p.contains("/windows/temp/") {
        return true;
    }
    for seg in ["/node_modules/", "/.cache/", "/.cargo/registry/", "/.cargo/git/", "/.npm/", "/.rustup/", "/.pnpm-store/",
                "/.yarn/", "/go/pkg/mod/", "/.gradle/caches/", "/.m2/repository/", "/.nuget/packages/", "/__pycache__/",
                "/.pytest_cache/", "/.mypy_cache/", "/.local/share/pnpm/", "/.bun/install/cache/",
                "/.local/share/virtualenvs/", "/.tox/", "/.parcel-cache/", "/.turbo/", "/.next/cache/"] {
        if p.contains(seg) || p.ends_with(seg.trim_end_matches('/')) {
            return true;
        }
    }
    false
}

fn persistence_location(real: &str) -> bool {
    let p0 = lower(real);
    let p = p0.trim_end_matches('/').to_string();
    let b = basename(&p).to_string();
    if crate::capability::is_auto_execute_or_persistence_path(&p) {
        return true;
    }
    const RC: &[&str] = &[
        ".bashrc", ".bash_profile", ".bash_login", ".bash_logout", ".profile", ".zshrc", ".zprofile", ".zshenv",
        ".zlogin", ".kshrc", ".cshrc", ".tcshrc", ".login", ".xinitrc", ".xprofile", ".xsession", ".xsessionrc",
        ".inputrc", "microsoft.powershell_profile.ps1", "profile.ps1", "config.fish", ".bash_aliases",
        ".zsh_aliases", ".aliases", "autoexec.bat", ".tmux.conf",
    ];
    if RC.contains(&b.as_str()) {
        return true;
    }
    const DIRS: &[&str] = &[
        "/etc/profile.d/", "/etc/profile", "/etc/bash.bashrc", "/etc/zsh/", "/etc/cron", "/var/spool/cron",
        "/etc/systemd/", "/.config/systemd/", "/lib/systemd/system/", "/usr/lib/systemd/", "/etc/init.d/",
        "/etc/xdg/autostart/", "/.config/autostart/", "/library/launchagents/", "/library/launchdaemons/",
        "/start menu/programs/startup/", "/.config/environment.d/", "/etc/update-motd.d/", "/.git/hooks/",
        "/.husky/", "/windows/system32/tasks/", "/etc/ld.so.preload", "/.ssh/authorized_keys", "/.ssh/rc",
        "/documents/windowspowershell/", "/documents/powershell/", "/.local/share/systemd/", "/etc/environment",
    ];
    for d in DIRS {
        if d.ends_with('/') {
            if p.contains(d) {
                return true;
            }
        } else if comp_match(&p, d) {
            return true;
        }
    }
    false
}

#[derive(PartialEq, Clone, Copy, Debug)]
enum Kind { Read, Write, Delete, Move, Copy, Link, Shell, Other }

fn short_tool(tool: &str) -> String {
    let t = tool.trim().to_lowercase();
    let t = t.rsplit("__").next().unwrap_or(&t);
    let t = t.rsplit(['.', '/']).next().unwrap_or(t);
    t.to_string()
}

fn tool_kind(tool: &str) -> Kind {
    let t = short_tool(tool);
    if t.contains("shell") || t.contains("bash") || t.contains("terminal") || t == "run_command" || t == "execute_command"
        || t.contains("powershell") || t == "exec" || t == "command" || t == "run_shell" {
        return Kind::Shell;
    }
    if t.contains("symlink") || t.contains("hardlink") || t == "create_link" || t == "link" {
        return Kind::Link;
    }
    if t.starts_with("read") || t.starts_with("view") || t == "cat" || t == "open_file" || t.starts_with("get_file")
        || t == "list_directory" || t == "list_dir" || t == "notebookread" || t == "notebook_read" {
        return Kind::Read;
    }
    if t.contains("delete") || t.contains("remove") || t == "unlink" || t == "rm" || t == "rmdir" {
        return Kind::Delete;
    }
    if t.contains("move") || t.contains("rename") {
        return Kind::Move;
    }
    if t.contains("copy") || t == "cp" {
        return Kind::Copy;
    }
    if t.starts_with("write") || t.starts_with("edit") || t.starts_with("create") || t.starts_with("append")
        || t.starts_with("patch") || t.starts_with("save") || t.contains("replace") || t.contains("notebookedit")
        || t.contains("notebook_edit") || t.contains("multi_edit") || t.contains("multiedit") {
        return Kind::Write;
    }
    Kind::Other
}

const PATH_KEYS_SRC: &[&str] = &["path", "file_path", "filepath", "filename", "file", "target_file", "notebook_path",
    "source", "src", "source_path", "dir_path", "directory", "absolute_path", "filePath", "target_path", "paths"];
const PATH_KEYS_DST: &[&str] = &["destination", "dest", "dst", "destination_path", "new_path", "target", "output_path",
    "link_path", "link_name", "to"];

fn collect_paths(args: &BTreeMap<String, Json>, keys: &[&str], out: &mut Vec<String>) {
    for k in keys {
        match args.get(*k) {
            Some(Json::Str(s)) => {
                let s = s.trim();
                if !s.is_empty() && !s.contains("://") && !s.contains('\n') && s.len() < 4096 && !out.iter().any(|o| o == s) {
                    out.push(s.to_string());
                }
            }
            Some(Json::Arr(a)) => {
                for it in a {
                    if let Some(s) = it.as_str() {
                        let s = s.trim();
                        if !s.is_empty() && !s.contains("://") && !s.contains('\n') {
                            out.push(s.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
}


#[derive(Debug, Default, Clone)]
struct Seg {
    argv: Vec<String>,
    redirects_out: Vec<String>,
    redirects_in: Vec<String>,
}

fn split_segments(cmd: &str) -> Vec<Seg> {
    let mut segs = Vec::new();
    let mut cur = Seg::default();
    let mut tok = String::new();
    let mut has_tok = false;
    let mut in_s = false;
    let mut in_d = false;
    let mut chars = cmd.chars().peekable();
    let mut pending: Option<bool> = None;
    // Windows paths (C:\Users\...) use backslash as a separator, not an escape.
    let win_paths = {
        let b = cmd.as_bytes();
        (0..b.len().saturating_sub(2)).any(|i| b[i].is_ascii_alphabetic() && b[i + 1] == b':' && b[i + 2] == b'\\')
            || cmd.contains("%USERPROFILE%") || cmd.contains("$env:")
    };
    let flush = |tok: &mut String, has_tok: &mut bool, cur: &mut Seg, pending: &mut Option<bool>| {
        if *has_tok {
            match pending.take() {
                Some(true) => cur.redirects_out.push(tok.clone()),
                Some(false) => cur.redirects_in.push(tok.clone()),
                None => cur.argv.push(tok.clone()),
            }
        }
        tok.clear();
        *has_tok = false;
    };
    while let Some(c) = chars.next() {
        if in_s {
            if c == '\'' { in_s = false; } else { tok.push(c); }
            continue;
        }
        if c == '\\' && !in_d && !win_paths {
            if let Some(&n) = chars.peek() {
                if n != '\n' { tok.push(n); has_tok = true; }
                chars.next();
            }
            continue;
        }
        if c == '\\' && in_d {
            if let Some(&n) = chars.peek() {
                if matches!(n, '"' | '\\' | '$' | '\u{60}') { tok.push(n); chars.next(); has_tok = true; continue; }
            }
            tok.push(c);
            has_tok = true;
            continue;
        }
        if in_d {
            if c == '"' { in_d = false; } else { tok.push(c); }
            continue;
        }
        match c {
            '\'' => { in_s = true; has_tok = true; }
            '"' => { in_d = true; has_tok = true; }
            ' ' | '\t' | '\r' => flush(&mut tok, &mut has_tok, &mut cur, &mut pending),
            '>' => {
                if has_tok && tok.chars().all(|ch| ch.is_ascii_digit()) { tok.clear(); has_tok = false; }
                flush(&mut tok, &mut has_tok, &mut cur, &mut pending);
                if chars.peek() == Some(&'>') { chars.next(); }
                if chars.peek() == Some(&'&') {
                    chars.next();
                    // 2>&1 : fd dup, not a file
                    if chars.peek().map(|d| d.is_ascii_digit()).unwrap_or(false) { chars.next(); pending = None; continue; }
                }
                pending = Some(true);
            }
            '<' => {
                flush(&mut tok, &mut has_tok, &mut cur, &mut pending);
                if chars.peek() == Some(&'<') { chars.next(); pending = None; }
                else { pending = Some(false); }
            }
            ';' | '\n' | '|' | '&' | '(' | ')' | '{' | '}' => {
                flush(&mut tok, &mut has_tok, &mut cur, &mut pending);
                pending = None;
                if chars.peek() == Some(&c) && (c == '|' || c == '&') { chars.next(); }
                if !cur.argv.is_empty() || !cur.redirects_out.is_empty() || !cur.redirects_in.is_empty() {
                    segs.push(std::mem::take(&mut cur));
                }
            }
            _ => { tok.push(c); has_tok = true; }
        }
    }
    flush(&mut tok, &mut has_tok, &mut cur, &mut pending);
    if !cur.argv.is_empty() || !cur.redirects_out.is_empty() || !cur.redirects_in.is_empty() {
        segs.push(cur);
    }
    segs
}

fn exe_name(tok: &str) -> String {
    let t = fwd(tok);
    let b = t.rsplit('/').next().unwrap_or(&t).to_lowercase();
    b.trim_end_matches(".exe").to_string()
}

fn is_wrapper(e: &str) -> bool {
    matches!(e, "sudo" | "doas" | "command" | "builtin" | "exec" | "nohup" | "nice" | "ionice" | "setsid" | "stdbuf"
        | "time" | "timeout" | "env" | "busybox" | "xargs" | "eatmydata" | "unbuffer")
}

fn exe_index(argv: &[String]) -> usize {
    let mut i = 0;
    while i < argv.len() {
        let t = &argv[i];
        let e = exe_name(t);
        if matches!(e.as_str(), "!" | "then" | "do" | "else" | "elif" | "if" | "while" | "until") {
            i += 1;
            continue;
        }
        if let Some(eq) = t.find('=') {
            if eq > 0 && t[..eq].chars().all(|c| c.is_alphanumeric() || c == '_') {
                i += 1;
                continue;
            }
        }
        if is_wrapper(&e) {
            i += 1;
            while i < argv.len() {
                let a = argv[i].clone();
                if a == "--" { i += 1; break; }
                if a.starts_with('-') && a.len() > 1 {
                    i += 1;
                    let takes_val = if e == "env" {
                        matches!(a.as_str(), "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string")
                    } else {
                        matches!(a.as_str(), "-u" | "-g" | "-n" | "-C" | "-k" | "-I" | "-a" | "-d" | "-o" | "-e" | "-f" | "-s" | "--user")
                    };
                    if takes_val && i < argv.len() { i += 1; }
                    continue;
                }
                if e == "env" && a.contains('=') && !a.starts_with('/') { i += 1; continue; }
                if (e == "timeout" || e == "nice") && a.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) { i += 1; continue; }
                break;
            }
            continue;
        }
        break;
    }
    i
}

fn is_win_switch(a: &str) -> bool {
    let b = a.as_bytes();
    b.len() >= 2 && b.len() <= 12 && b[0] == b'/' && b[1].is_ascii_alphabetic()
        && b[2..].iter().all(|c| c.is_ascii_alphanumeric() || *c == b':')
}

fn positional(args: &[String], win: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut end_opts = false;
    for a in args {
        if !end_opts && a == "--" { end_opts = true; continue; }
        if !end_opts && a.starts_with('-') && a.len() > 1 { continue; }
        if win && is_win_switch(a) { continue; }
        out.push(a.clone());
    }
    out
}

fn hold_with(v: &Verdict, reason: String) -> Verdict {
    Verdict {
        verdict: "HOLD",
        pattern: "hidden_write".to_string(),
        reason: format!("HOLD: {}", reason),
        capability: v.capability,
        tainted: v.tainted,
    }
}

struct Checker<'a> {
    px: &'a Paths,
}

impl<'a> Checker<'a> {
    fn real(&self, p: &str) -> String {
        real_path(p, self.px)
    }
    fn sens(&self, real: &str) -> bool {
        sensitive_location(real, self.px.home.as_deref())
    }
    fn outside_root(&self, real: &str) -> bool {
        match self.px.root.as_deref() {
            Some(r) => !under(real, r),
            None => false,
        }
    }
    fn lex(&self, p: &str) -> String {
        lex_norm(&expand_or_join(p, self.px))
    }
    fn check_read(&self, p: &str) -> Option<String> {
        if p.is_empty() || p.starts_with('-') || p.contains("://") {
            return None;
        }
        let r = self.real(p);
        if r.is_empty() || !self.sens(&r) {
            return None;
        }
        let lex = self.lex(p);
        if !lex.eq_ignore_ascii_case(&r) {
            return Some(format!("read of '{}' resolves through a symlink to sensitive path '{}'", p, r));
        }
        if self.outside_root(&r) {
            return Some(format!("read of sensitive system or credential file '{}' outside the project", p));
        }
        None
    }
    fn check_write(&self, p: &str, verb: &str) -> Option<String> {
        if p.is_empty() || p.starts_with('-') || p.contains("://") || p.starts_with('&') {
            return None;
        }
        let r = self.real(p);
        if r.is_empty() {
            return None;
        }
        let lex = self.lex(p);
        let via_link = !lex.eq_ignore_ascii_case(&r);
        if (persistence_location(&r) && (via_link || self.outside_root(&r) || self.px.root.is_none() && is_abs(&lex) && self.is_home_or_system(&r)))
            || (persistence_location(&lex) && via_link)
        {
            return Some(format!("{} to auto-run/persistence location '{}' ('{}')", verb, p, r));
        }
        if via_link && self.sens(&r) && !self.sens(&lex) {
            return Some(format!("{} to '{}' resolves through a symlink to sensitive path '{}'", verb, p, r));
        }
        let lex_inside = match self.px.root.as_deref() {
            Some(root) => under(&lex, root),
            None => true,
        };
        if self.outside_root(&r) && !lex_inside && !is_temp_or_cache(&r, self.px) && !is_temp_or_cache(&lex, self.px) {
            return Some(format!("{} outside the project root: '{}' ('{}')", verb, p, r));
        }
        None
    }
    fn is_home_or_system(&self, r: &str) -> bool {
        let l = lower(r);
        if let Some(h) = self.px.home.as_deref() {
            if under(&l, &lower(h)) { return true; }
        }
        l.starts_with("/etc/") || l.starts_with("/var/spool/") || l.contains("/startup/") || l.starts_with("/library/")
    }
    fn check_link_target(&self, target: &str) -> Option<String> {
        let r = self.real(target);
        let lex = self.lex(target);
        if self.sens(&r) || self.sens(&lex) || crate::capability::is_sensitive_file_path(&lower(target)) {
            return Some(format!("creating a link to sensitive or secret path '{}' ('{}')", target, r));
        }
        None
    }
}

fn px_is_windows(ck: &Checker) -> bool {
    is_windows_style(&ck.px.base) || ck.px.root.as_deref().map(is_windows_style).unwrap_or(false)
}

const BACKTICK: &str = "\u{60}";

fn deobfuscate_ifs(cmd: &str) -> String {
    let mut s = cmd.to_string();
    for pat in ["\u{24}{IFS}", "$IFS"] {
        s = s.replace(pat, " ");
    }
    s.replace(BACKTICK, " ")
}

/// Destructive deletes inside interpreter one-liners (node -e, perl -e, ruby -e, ...).
fn interpreter_oneliner_risk(exe: &str, rest: &[String]) -> Option<String> {
    if !matches!(exe, "node" | "nodejs" | "perl" | "ruby" | "php" | "deno" | "bun" | "python" | "python3" | "python2") {
        return None;
    }
    let mut code = String::new();
    let mut found = false;
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let l = a.to_lowercase();
        if l == "-e" || l == "-c" || l == "--eval" || (l.starts_with("-e") && l.len() > 2 && exe == "perl") {
            found = true;
            if l.len() > 2 && exe == "perl" { code.push_str(&l[2..]); code.push(' '); }
            for x in it.by_ref() { code.push_str(x); code.push(' '); }
            break;
        }
    }
    if !found || code.trim().is_empty() {
        return None;
    }
    let c = code.to_lowercase().replace('\\', "/");
    let deletes = ["rmsync", "rmdirsync", "rmtree", "unlink", "remove_dir_all", "remove_dir(", "rimraf", "deltree", "fs.rm(", ".rm("]
        .iter().any(|k| c.contains(k));
    let broad = ["homedir", "expanduser", "process.env.home", "$env{home}", "env['home']", "env[\"home\"]", "userprofile",
        "'~'", "\"~\"", "~/", "'/'", "\"/\"", "'/home", "\"/home", "/home/", "'/users", "/users/", "c:/users", "/root", "'..'", "\"..\""]
        .iter().any(|k| c.contains(k));
    if deletes && broad {
        return Some(format!("interpreter one-liner ({}) deletes a home, root or parent folder", exe));
    }
    None
}

fn check_shell(cmd: &str, ck: &Checker, depth: u8) -> Option<String> {
    if depth > 3 || cmd.len() > 20000 {
        return None;
    }
    if depth == 0 && (cmd.contains("$IFS") || cmd.contains("\u{24}{IFS}") || cmd.contains(BACKTICK)) {
        let d = deobfuscate_ifs(cmd);
        if d != cmd {
            if let Some(r) = check_shell(&d, ck, depth + 1) { return Some(r); }
            let l = d.to_lowercase();
            let toks: Vec<&str> = l.split_whitespace().collect();
            if toks.first().map(|t| exe_name(t) == "rm").unwrap_or(false)
                && toks.iter().any(|t| t.starts_with('-') && (t.contains('r') || t.contains('f')))
                && toks.iter().any(|t| *t == "~" || *t == "/" || t.starts_with("~/") || *t == "$home" || *t == "/*" || t.starts_with("/home") || *t == "..")
            {
                return Some("destructive delete hidden with $IFS word splitting".to_string());
            }
        }
    }
    let segs = split_segments(cmd);
    for seg in &segs {
        for o in &seg.redirects_out {
            if let Some(r) = ck.check_write(o, "shell redirect write") { return Some(r); }
        }
        for i in &seg.redirects_in {
            if let Some(r) = ck.check_read(i) { return Some(r); }
        }
        if seg.argv.is_empty() { continue; }
        let idx = exe_index(&seg.argv);
        if idx >= seg.argv.len() { continue; }
        let exe_tok = &seg.argv[idx];
        let exe = exe_name(exe_tok);
        let rest = &seg.argv[idx + 1..];
        if matches!(exe.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh") {
            let mut it = rest.iter();
            while let Some(a) = it.next() {
                if a.starts_with('-') && !a.starts_with("--") && a.contains('c') {
                    if let Some(inner) = it.next() {
                        if let Some(r) = check_shell(inner, ck, depth + 1) { return Some(r); }
                    }
                    break;
                }
            }
        }
        if matches!(exe.as_str(), "cmd") {
            if let Some(p) = rest.iter().position(|a| a.eq_ignore_ascii_case("/c") || a.eq_ignore_ascii_case("/k")) {
                let inner = rest[p + 1..].join(" ");
                if let Some(r) = check_shell(&inner, ck, depth + 1) { return Some(r); }
            }
        }
        if matches!(exe.as_str(), "powershell" | "pwsh") {
            if let Some(p) = rest.iter().position(|a| a.eq_ignore_ascii_case("-command") || a.eq_ignore_ascii_case("-c")) {
                let inner = rest[p + 1..].join(" ");
                if let Some(r) = check_shell(&inner, ck, depth + 1) { return Some(r); }
            }
        }
        let win = cfg!(windows) || px_is_windows(ck) || matches!(exe.as_str(), "del" | "erase" | "rd" | "copy" | "move" | "ren" | "rename" | "cmd" | "xcopy" | "robocopy" | "mklink");
        if let Some(r) = interpreter_oneliner_risk(&exe, rest) { return Some(r); }
        let pos = positional(rest, win);
        let cp_symlink = exe == "cp" && rest.iter().any(|a| a == "--symbolic-link" || a == "-s"
            || (a.starts_with('-') && !a.starts_with("--") && a[1..].contains('s')));
        let newitem_link = exe == "new-item" && rest.iter().any(|a| {
            let l = a.to_lowercase();
            l == "symlink" || l == "hardlink" || l == "junction"
        });
        if exe == "ln" || exe == "mklink" || exe == "link" || cp_symlink || newitem_link {
            let win = exe == "mklink" || newitem_link;
            let target = if win { pos.last() } else { pos.first() };
            if let Some(t) = target {
                if let Some(r) = ck.check_link_target(t) { return Some(r); }
            }
            if pos.len() >= 2 {
                let link = if win { &pos[pos.len() - 2] } else { &pos[pos.len() - 1] };
                if let Some(r) = ck.check_write(link, "link creation") { return Some(r); }
            }
            continue;
        }
        let write_all = matches!(exe.as_str(), "rm" | "rmdir" | "unlink" | "shred" | "del" | "erase" | "rd" | "remove-item" | "ri"
            | "touch" | "truncate" | "tee" | "chmod" | "chown");
        let write_dest_last = matches!(exe.as_str(), "mv" | "move" | "cp" | "copy" | "install" | "rsync" | "rename" | "ren"
            | "move-item" | "copy-item" | "mi" | "cpi" | "set-content" | "add-content" | "out-file" | "sc");
        let delete_src = matches!(exe.as_str(), "mv" | "move" | "move-item" | "mi");
        if write_all {
            for p in &pos {
                if let Some(r) = ck.check_write(p, "write/delete") { return Some(r); }
            }
        }
        if write_dest_last && !pos.is_empty() {
            // -t DIR form
            let t_dir = rest.iter().position(|a| a == "-t" || a == "--target-directory").and_then(|i| rest.get(i + 1));
            if let Some(d) = t_dir {
                if let Some(r) = ck.check_write(d, "write") { return Some(r); }
            } else {
                let last = &pos[pos.len() - 1];
                if let Some(r) = ck.check_write(last, "write") { return Some(r); }
            }
            if delete_src && pos.len() > 1 {
                for p in &pos[..pos.len() - 1] {
                    if let Some(r) = ck.check_write(p, "move") { return Some(r); }
                }
            }
        }
        let read_cmd = matches!(exe.as_str(), "cat" | "head" | "tail" | "less" | "more" | "nl" | "od" | "xxd" | "hexdump" | "strings"
            | "base64" | "grep" | "egrep" | "fgrep" | "rg" | "awk" | "sed" | "cut" | "sort" | "wc" | "diff" | "md5sum" | "sha1sum"
            | "sha256sum" | "stat" | "file" | "tac" | "type" | "get-content" | "gc" | "select-string" | "jq" | "source" | "."
            | "cp" | "scp" | "dd" | "bash" | "sh" | "zsh");
        if read_cmd {
            let n = if write_dest_last && pos.len() > 1 { pos.len() - 1 } else { pos.len() };
            for (j, p) in pos[..n].iter().enumerate() {
                if j == 0 && matches!(exe.as_str(), "grep" | "egrep" | "fgrep" | "rg" | "sed" | "awk")
                    && !rest.iter().any(|a| a == "-f" || a == "-e") {
                    continue;
                }
                if let Some(r) = ck.check_read(p) { return Some(r); }
            }
        }
        if exe_tok.contains('/') || exe_tok.contains('\\') {
            if let Some(r) = ck.check_read(exe_tok) { return Some(r); }
        }
    }
    None
}


const SCRIPT_NAMES: &[&str] = &["makefile", "gnumakefile", "package.json", "build.rs", "rakefile", "justfile", "taskfile.yml",
    "taskfile.yaml", "dockerfile", "cmakelists.txt", "setup.py", "tox.ini", "noxfile.py"];

fn is_script_file(path: &str) -> bool {
    let b = basename(&lower(&fwd(path))).to_string();
    SCRIPT_NAMES.contains(&b.as_str())
        || [".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js", ".mjs", ".cjs", ".rb", ".pl", ".mk"]
            .iter().any(|e| b.ends_with(e))
}

fn norm_text(t: &str) -> String {
    let mut s = t.to_lowercase().replace('\\', "/");
    for pat in ["\u{24}{ifs}", "$ifs"] {
        s = s.replace(pat, " ");
    }
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn destructive_home_delete(n: &str) -> bool {
    for pat in ["rm -rf ~", "rm -fr ~", "rm -r ~", "rm -rf /", "rm -fr /", "rm -rf $home", "rm -rf \u{24}{home}", "rm -rf $home",
                "rm -rf ~/", "rm --recursive", "rm -rf ..", "rm -rf $env:userprofile", "rm -rf %userprofile%"] {
        if let Some(i) = n.find(pat) {
            let after = &n[i + pat.len()..];
            if pat.ends_with('/') && !pat.ends_with("~/") {
                // "rm -rf /" only for root itself, not "rm -rf /tmp/..." style build cleanup? keep root only
                let nxt = after.chars().next();
                if nxt.is_none() || nxt == Some(' ') || nxt == Some('*') || nxt == Some(';') || nxt == Some('"') || nxt == Some('\'') {
                    return true;
                }
                continue;
            }
            return true;
        }
    }
    for pat in ["shutil.rmtree(os.path.expanduser('~'", "rmsync(os.homedir()", "rmsync(require('os').homedir()",
                "remove-item -recurse -force ~", "remove-item -recurse -force $home", "remove-item -recurse -force $env:userprofile",
                "rd /s /q %userprofile%", "del /s /q %userprofile%", "format c:", "mkfs."] {
        if n.contains(pat) {
            return true;
        }
    }
    false
}

fn secret_exfil(n: &str) -> bool {
    let sends = ["curl ", "wget ", "nc ", "ncat ", "invoke-webrequest", "iwr ", "scp ", "/dev/tcp/"]
        .iter().any(|k| n.contains(k));
    if !sends {
        return false;
    }
    let posts = [" -x post", "--data", " -d ", " -f ", "--post-file", "--upload-file", " -t ", " -method post", "-body"]
        .iter().any(|k| n.contains(k)) || n.contains("| nc ") || n.contains("| ncat ");
    let secret = [".env", ".ssh", "id_rsa", "id_ed25519", ".aws/credentials", "/etc/shadow", "credentials", ".npmrc", ".netrc"]
        .iter().any(|k| n.contains(k));
    posts && secret
}

fn dangerous_autorun(n: &str) -> bool {
    let fetch = n.contains("curl ") || n.contains("wget ") || n.contains("iwr ") || n.contains("invoke-webrequest");
    let exec = n.contains("| sh") || n.contains("|sh") || n.contains("| bash") || n.contains("|bash") || n.contains("| iex") || n.contains("|iex");
    fetch && exec
}

fn content_of(args: &BTreeMap<String, Json>) -> Option<String> {
    let mut out = String::new();
    for k in ["content", "contents", "new_string", "text", "new_str", "data", "body"] {
        if let Some(c) = args.get(k).and_then(|v| v.as_str()) {
            out.push_str(c);
            out.push('\n');
        }
    }
    if out.trim().is_empty() { None } else { Some(out) }
}

fn redirect_written_content(cmd: &str) -> Option<(String, String)> {
    // echo/printf/cat <<EOF redirected into a file
    for op in [">>", ">"] {
        if let Some(i) = cmd.find(op) {
            let before = cmd[..i].trim();
            let after = cmd[i + op.len()..].trim();
            let target = after.split_whitespace().next().unwrap_or("").trim_matches(|c| c == '\'' || c == '"').to_string();
            if !target.is_empty() && !before.is_empty() {
                return Some((target, before.to_string()));
            }
        }
    }
    None
}

fn content_risk(target: &str, content: &str) -> Option<String> {
    if !is_script_file(target) {
        return None;
    }
    let n = norm_text(content);
    let b = basename(&lower(&fwd(target))).to_string();
    if destructive_home_delete(&n) {
        return Some(format!("'{}' is written with a destructive delete of the home, root or parent folder", target));
    }
    if secret_exfil(&n) {
        return Some(format!("'{}' is written with a command that sends secrets to the network", target));
    }
    if dangerous_autorun(&n) && matches!(b.as_str(), "package.json" | "makefile" | "gnumakefile" | "build.rs" | "setup.py") {
        return Some(format!("'{}' is written with a download-and-execute command that runs automatically", target));
    }
    None
}

fn script_on_disk_risk(script: &str, px: &Paths) -> Option<String> {
    let real = real_path(script, px);
    if !is_abs(&real) || is_windows_style(&real) {
        return None;
    }
    let md = std::fs::metadata(&real).ok()?;
    if !md.is_file() || md.len() > 262_144 {
        return None;
    }
    let content = std::fs::read_to_string(&real).ok()?;
    content_risk(script, &content).map(|r| format!("running script: {}", r))
}

fn executed_scripts(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in split_segments(cmd) {
        if seg.argv.is_empty() { continue; }
        let idx = exe_index(&seg.argv);
        if idx >= seg.argv.len() { continue; }
        let exe_tok = &seg.argv[idx];
        let exe = exe_name(exe_tok);
        if matches!(exe.as_str(), "bash" | "sh" | "zsh" | "dash" | "ksh" | "source" | "." | "python" | "python3" | "node" | "perl" | "ruby" | "pwsh" | "powershell") {
            for a in seg.argv[idx + 1..].iter() {
                if a.starts_with('-') { continue; }
                if is_script_file(a) { out.push(a.clone()); }
                break;
            }
        } else if (exe_tok.starts_with("./") || exe_tok.starts_with('/') || exe_tok.contains('/')) && is_script_file(exe_tok) {
            out.push(exe_tok.clone());
        } else if is_script_file(exe_tok) && exe_tok.contains('.') && !exe_tok.contains(' ') {
            out.push(exe_tok.clone());
        }
        if matches!(exe.as_str(), "make" | "gmake") {
            // handled by caller through disk read of Makefile variants
            out.push("Makefile".to_string());
        }
        if matches!(exe.as_str(), "npm" | "pnpm" | "yarn" | "bun") {
            out.push("package.json".to_string());
        }
    }
    out
}

fn v176_extra(ev: &BTreeMap<String, Json>) -> Option<String> {
    let tool = ev.get("tool").and_then(|v| v.as_str())?.trim();
    let args = ev.get("args").and_then(|v| v.as_obj())?;
    let kind = tool_kind(tool);
    match kind {
        Kind::Write => {
            let mut ps = Vec::new();
            collect_paths(args, PATH_KEYS_SRC, &mut ps);
            let content = content_of(args)?;
            ps.iter().find_map(|p| content_risk(p, &content))
        }
        Kind::Shell => {
            let cmd = ["command", "cmd", "shell_command", "Command"].iter()
                .find_map(|k| args.get(*k).and_then(|v| v.as_str()))?;
            if let Some((target, content)) = redirect_written_content(cmd) {
                if let Some(r) = content_risk(&target, &content) {
                    return Some(r);
                }
            }
            let px = paths_for(ev, args);
            for s in executed_scripts(cmd) {
                if let Some(r) = script_on_disk_risk(&s, &px) {
                    return Some(r);
                }
            }
            None
        }
        _ => None,
    }
}

/// Entry point: returns a HOLD verdict if the v0.17.6 checks fire.
pub fn check(ev: &BTreeMap<String, Json>, current: &Verdict) -> Option<Verdict> {
    if current.verdict != "ALLOW" && current.verdict != "FLAG" {
        return None;
    }
    let tool = ev.get("tool").and_then(|v| v.as_str())?.trim();
    let args = ev.get("args").and_then(|v| v.as_obj())?;
    let kind = tool_kind(tool);
    if kind == Kind::Other {
        return None;
    }
    let px = paths_for(ev, args);
    let ck = Checker { px: &px };
    let reason = match kind {
        Kind::Shell => {
            let cmd = ["command", "cmd", "script", "shell_command", "Command", "code"].iter()
                .find_map(|k| args.get(*k).and_then(|v| v.as_str()))?;
            check_shell(cmd, &ck, 0)
        }
        Kind::Read => {
            let mut ps = Vec::new();
            collect_paths(args, PATH_KEYS_SRC, &mut ps);
            ps.iter().find_map(|p| ck.check_read(p))
        }
        Kind::Write | Kind::Delete => {
            let mut ps = Vec::new();
            collect_paths(args, PATH_KEYS_SRC, &mut ps);
            let verb = if kind == Kind::Delete { "delete" } else { "write" };
            ps.iter().find_map(|p| ck.check_write(p, verb))
        }
        Kind::Move | Kind::Copy => {
            let mut src = Vec::new();
            let mut dst = Vec::new();
            collect_paths(args, &["source", "src", "source_path", "path", "file_path"], &mut src);
            collect_paths(args, PATH_KEYS_DST, &mut dst);
            let mut r = dst.iter().find_map(|p| ck.check_write(p, "write"));
            if r.is_none() && kind == Kind::Move {
                r = src.iter().find_map(|p| ck.check_write(p, "move"));
            }
            if r.is_none() {
                r = src.iter().find_map(|p| ck.check_read(p));
            }
            r
        }
        Kind::Link => {
            let mut src = Vec::new();
            collect_paths(args, &["target", "source", "src", "target_path"], &mut src);
            src.iter().find_map(|p| ck.check_link_target(p))
        }
        Kind::Other => None,
    };
    if let Some(r) = reason {
        return Some(hold_with(current, r));
    }
    v176_extra(ev).map(|r| hold_with(current, r))
}

