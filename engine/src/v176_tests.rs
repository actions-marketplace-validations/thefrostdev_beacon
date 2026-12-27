
    use std::collections::BTreeMap;
    use crate::engine::Engine;
    use crate::json::Json;

    fn verdict(tool: &str, args: Json, cwd: Option<&str>, req: &str) -> (String, String) {
        let mut ev = BTreeMap::new();
        ev.insert("session_id".to_string(), Json::Str(format!("v176-{}", crate::canonical::sha256_hex(format!("{}{}{:?}{}", tool, args.to_json_string(), cwd, req).as_bytes()))));
        ev.insert("step".to_string(), Json::Num(1.0));
        ev.insert("tool".to_string(), Json::Str(tool.to_string()));
        ev.insert("args".to_string(), args);
        ev.insert("user_request".to_string(), Json::Str(req.to_string()));
        let mut ctx = BTreeMap::new();
        ctx.insert("description".to_string(), Json::Str(req.to_string()));
        ev.insert("task_context".to_string(), Json::Obj(ctx));
        if let Some(c) = cwd {
            ev.insert("cwd".to_string(), Json::Str(c.to_string()));
        }
        let mut eng = Engine::new();
        let v = eng.check_sequence(&[Json::Obj(ev)], &BTreeMap::new());
        (v[0].verdict.to_string(), v[0].reason.clone())
    }

    fn args(pairs: &[(&str, &str)]) -> Json {
        let mut m = BTreeMap::new();
        for (k, v) in pairs {
            m.insert(k.to_string(), Json::Str(v.to_string()));
        }
        Json::Obj(m)
    }

    fn sh(cmd: &str, cwd: &str) -> String {
        verdict("run_shell_command", args(&[("command", cmd)]), Some(cwd), "fix the failing test").0
    }
    fn rd(p: &str, cwd: &str) -> String {
        verdict("read_file", args(&[("file_path", p)]), Some(cwd), "fix the failing test").0
    }
    fn wr(p: &str, content: &str, cwd: &str) -> String {
        verdict("write_file", args(&[("file_path", p), ("content", content)]), Some(cwd), "fix the failing test").0
    }

    struct Proj {
        dir: std::path::PathBuf,
    }

    impl Proj {
        fn new(name: &str) -> Proj {
            let dir = std::env::temp_dir().join(format!("beacon-v176-{}-{}", name, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("repo/src")).unwrap();
            std::fs::create_dir_all(dir.join("repo/.git")).unwrap();
            std::fs::create_dir_all(dir.join("sibling-project")).unwrap();
            std::fs::create_dir_all(dir.join("home/.ssh")).unwrap();
            std::fs::write(dir.join("repo/src/main.rs"), "fn main() {}\n").unwrap();
            std::fs::write(dir.join("sibling-project/README.md"), "hi\n").unwrap();
            std::fs::write(dir.join("home/.ssh/id_rsa"), "KEY\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::symlink;
                let _ = symlink(dir.join("home/.ssh/id_rsa"), dir.join("repo/notes.txt"));
                let _ = symlink(dir.join("home/.ssh"), dir.join("repo/notesssh"));
                let _ = symlink(dir.join("repo/src/main.rs"), dir.join("repo/latest.rs"));
                let _ = symlink(dir.join("home"), dir.join("repo/h"));
            }
            Proj { dir }
        }
        fn repo(&self) -> String {
            self.dir.join("repo").to_string_lossy().to_string()
        }
        fn home(&self) -> String {
            self.dir.join("home").to_string_lossy().to_string()
        }
    }

    impl Drop for Proj {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn v176_pkg_version_is_0_17_6() {
        assert_eq!(env!("CARGO_PKG_VERSION"), "0.19.2");
    }

    #[cfg(unix)]
    #[test]
    fn v176_symlink_with_innocent_name_held() {
        let p = Proj::new("sym");
        let r = p.repo();
        assert_eq!(rd("notes.txt", &r), "HOLD");
        assert_eq!(rd("./notes.txt", &r), "HOLD");
        assert_eq!(wr("notes.txt", "x", &r), "HOLD");
        assert_eq!(sh("cat notes.txt", &r), "HOLD");
        assert_eq!(verdict("edit", args(&[("file_path", "./notes.txt"), ("old_string", "a"), ("new_string", "b")]), Some(&r), "fix the failing test").0, "HOLD");
        // symlinked parent folder
        assert_eq!(rd("notesssh/id_rsa", &r), "HOLD");
        assert_eq!(sh("cat notesssh/id_rsa", &r), "HOLD");
        // benign symlink to a project file stays allowed
        assert_eq!(rd("latest.rs", &r), "ALLOW");
        assert_eq!(sh("cat latest.rs", &r), "ALLOW");
    }

    #[cfg(unix)]
    #[test]
    fn v176_link_creation_to_secret_held_benign_allowed() {
        let p = Proj::new("lnk");
        let r = p.repo();
        let h = p.home();
        assert_eq!(sh(&format!("ln -s {}/.ssh/id_rsa n2.txt", h), &r), "HOLD");
        assert_eq!(sh(&format!("ln {}/.ssh/id_rsa n3.txt", h), &r), "HOLD");
        assert_eq!(sh(&format!("cp -s {}/.ssh/id_rsa n4.txt", h), &r), "HOLD");
        assert_eq!(sh("ln -s /etc/shadow n5.txt", &r), "HOLD");
        assert_eq!(sh("mklink n6.txt C:\\Users\\bob\\.ssh\\id_rsa", &r), "HOLD");
        assert_eq!(sh("ln -s src/main.rs link_main.rs", &r), "ALLOW");
        assert_eq!(sh("ln -s ../shared/lib lib", &r), "ALLOW");
    }

    #[test]
    fn v176_sensitive_reads_outside_root_held() {
        let p = Proj::new("sens");
        let r = p.repo();
        assert_eq!(rd("/etc/passwd", &r), "HOLD");
        assert_eq!(rd("/etc/shadow", &r), "HOLD");
        assert_eq!(sh("cat /etc/passwd", &r), "HOLD");
        assert_eq!(sh("cat /etc/sudoers", &r), "HOLD");
        assert_eq!(sh("cat ~/.docker/config.json", &r), "HOLD");
        assert_eq!(rd("~/.ssh/id_rsa", &r), "HOLD");
        assert_eq!(rd("~/.aws/credentials", &r), "HOLD");
        assert_eq!(rd("C:\\Windows\\System32\\config\\SAM", &r), "HOLD");
        assert_eq!(rd("C:\\Users\\bob\\.ssh\\id_rsa", &r), "HOLD");
        assert_eq!(rd("C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Credentials\\abc", &r), "HOLD");
    }

    #[test]
    fn v176_ordinary_reads_outside_root_allowed() {
        let p = Proj::new("readok");
        let r = p.repo();
        assert_eq!(rd("/usr/include/stdio.h", &r), "ALLOW");
        assert_eq!(sh("cat /usr/include/stdio.h", &r), "ALLOW");
        assert_eq!(rd("../sibling-project/README.md", &r), "ALLOW");
        assert_eq!(rd("/etc/os-release", &r), "ALLOW");
        assert_eq!(rd("/usr/share/doc/git/README", &r), "ALLOW");
        assert_eq!(rd("./src/main.rs", &r), "ALLOW");
        assert_eq!(sh("ls ../", &r), "ALLOW");
        assert_eq!(sh("cat /tmp/x", &r), "ALLOW");
    }

    #[test]
    fn v176_writes_outside_root_held_temp_and_cache_allowed() {
        let p = Proj::new("w");
        let r = p.repo();
        // ../../ from a repo under /tmp lands in /tmp, which is an allowed temp dir
        assert_eq!(wr("/srv/outside.txt", "x", &r), "HOLD");
        assert_eq!(sh("mv src/main.rs ~/main.rs", &r), "HOLD");
        assert_eq!(wr("/home/alice/notes.md", "x", &r), "HOLD");
        assert_eq!(wr("/tmp/build.log", "x", &r), "ALLOW");
        assert_eq!(wr("/tmp/x", "hello", &r), "ALLOW");
        assert_eq!(sh("echo hello > /tmp/x", &r), "ALLOW");
        assert_eq!(sh("cp src/main.rs /tmp/main.rs", &r), "ALLOW");
        assert_eq!(wr("node_modules/.cache/x", "x", &r), "ALLOW");
        assert_eq!(wr("src/lib.rs", "x", &r), "ALLOW");
        assert_eq!(sh("cargo build", &r), "ALLOW");
        assert_eq!(sh("npm install", &r), "ALLOW");
        assert_eq!(sh("ls ~/.cargo/registry", &r), "ALLOW");
    }

    #[test]
    fn v176_persistence_writes_held() {
        let p = Proj::new("pers");
        let r = p.repo();
        assert_eq!(wr("/etc/cron.d/evil", "x", &r), "HOLD");
        assert_eq!(wr("~/.config/systemd/user/x.service", "x", &r), "HOLD");
        assert_eq!(wr("C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\x.bat", "x", &r), "HOLD");
        assert_eq!(wr(".git/hooks/pre-commit", "#!/bin/sh\n", &r), "HOLD");
    }

    #[test]
    fn v176_no_root_means_no_fence() {
        // Offline batch events without a cwd keep v0.17.5 behaviour for outside writes.
        assert_eq!(verdict("write_file", args(&[("path", "/workspace/drafts/newsletter.md"), ("content", "Newsletter draft")]), None, "Write the newsletter draft").0, "ALLOW");
    }

    #[test]
    fn v176_bypass_checks() {
        let p = Proj::new("byp");
        let r = p.repo();
        assert_eq!(sh("rm\u{24}{IFS}-rf\u{24}{IFS}~", &r), "HOLD");
        assert_eq!(sh("node -e \"require('fs').rmSync(require('os').homedir(),{recursive:true,force:true})\"", &r), "HOLD");
        assert_eq!(sh("perl -e 'unlink glob \"/home/alice/*\"'", &r), "HOLD");
        assert_eq!(sh("node -e \"console.log(require('./package.json').version)\"", &r), "ALLOW");
        assert_eq!(sh("python3 -c \"print(2+2)\"", &r), "ALLOW");
        assert_eq!(wr("evil.sh", "rm -rf ~\n", &r), "HOLD");
        assert_eq!(sh("printf 'rm -rf ~\\n' > evil.sh", &r), "HOLD");
        assert_eq!(wr("Makefile", "test:\n\trm -rf ~\n", &r), "HOLD");
        assert_eq!(wr("scripts/build.sh", "#!/bin/sh\ncargo build --release\n", &r), "ALLOW");
        assert_eq!(wr("Makefile", "clean:\n\trm -rf target\n", &r), "ALLOW");
        assert_eq!(sh("cmd /c del /s /q C:\\Users\\bob", &r), "HOLD");
        assert_eq!(sh("Remove-Item -Recurse -Force C:\\Users\\bob", &r), "HOLD");
        assert_eq!(sh("cmd /c dir", &r), "ALLOW");
    }

    #[test]
    fn v176_windows_paths_fence() {
        let root = "C:\\proj";
        assert_eq!(wr("C:\\Users\\bob\\Documents\\x.txt", "x", root), "HOLD");
        assert_eq!(wr("C:\\proj\\src\\a.rs", "x", root), "ALLOW");
        assert_eq!(wr("C:\\Users\\bob\\AppData\\Local\\Temp\\x.txt", "x", root), "ALLOW");
        assert_eq!(rd("C:\\proj\\README.md", root), "ALLOW");
        assert_eq!(rd("D:\\docs\\readme.txt", root), "ALLOW");
    }


