//! Inbound + Outbound OS firewall air-gap, managed hosts AI domain sinkhole,
//! and WSL/Docker/VM shutdown for Beacon AI Kill Switch.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const HOSTS_BEGIN: &str = "# BEGIN BEACON AI KILL SWITCH";
pub const HOSTS_END: &str = "# END BEACON AI KILL SWITCH";

pub const AI_SINKHOLE_DOMAINS: &[&str] = &[
    "api.openai.com",
    "chatgpt.com",
    "chat.openai.com",
    "auth.openai.com",
    "api.anthropic.com",
    "claude.ai",
    "api.x.ai",
    "x.ai",
    "generativelanguage.googleapis.com",
    "gemini.google.com",
    "aistudio.google.com",
    "api.deepseek.com",
    "chat.deepseek.com",
    "openrouter.ai",
    "api.together.xyz",
    "api.groq.com",
    "api.mistral.ai",
    "chat.mistral.ai",
    "api.cohere.ai",
    "api.perplexity.ai",
    "perplexity.ai",
    "huggingface.co",
    "api-inference.huggingface.co",
    "api.replicate.com",
    "api.fireworks.ai",
    "api.cerebras.ai",
    "api.sambanova.ai",
    "ollama.com",
    "registry.ollama.ai",
    "copilot.microsoft.com",
    "poe.com",
    "character.ai",
];

pub fn hosts_path() -> PathBuf {
    if let Ok(p) = std::env::var("BEACON_HOSTS_PATH") {
        let t = p.trim();
        if !t.is_empty() {
            return PathBuf::from(t);
        }
    }
    #[cfg(windows)]
    {
        PathBuf::from("C:\\Windows\\System32\\drivers\\etc\\hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

pub fn build_hosts_block(trailing_newline: bool) -> String {
    let mut s = String::new();
    s.push_str(HOSTS_BEGIN);
    s.push('\n');
    for d in AI_SINKHOLE_DOMAINS {
        s.push_str(&format!("0.0.0.0 {}\n", d));
        s.push_str(&format!(":: {}\n", d));
    }
    s.push_str(HOSTS_END);
    if trailing_newline {
        s.push('\n');
    }
    s
}

/// Removes any Beacon-managed block from hosts content, restoring original bytes exactly.
pub fn strip_hosts_block(content: &str) -> String {
    let Some(begin_idx) = content.find(HOSTS_BEGIN) else {
        return content.to_string();
    };
    let Some(rel_end) = content[begin_idx..].find(HOSTS_END) else {
        return content.to_string();
    };
    let end_after_marker = begin_idx + rel_end + HOSTS_END.len();
    let has_trailing_nl = content[end_after_marker..].starts_with('\n');
    let cut_end = if has_trailing_nl {
        end_after_marker + 1
    } else {
        end_after_marker
    };
    let cut_start = if !has_trailing_nl && begin_idx > 0 && content.as_bytes()[begin_idx - 1] == b'\n' {
        begin_idx - 1
    } else {
        begin_idx
    };
    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..cut_start]);
    out.push_str(&content[cut_end..]);
    out
}

/// Idempotently applies the Beacon AI domain sinkhole block to the hosts file.
pub fn apply_hosts_block_at(path: &Path) -> Result<(), String> {
    let orig = if path.exists() {
        fs::read_to_string(path).map_err(|e| format!("read hosts {:?}: {}", path, e))?
    } else {
        String::new()
    };
    let clean = strip_hosts_block(&orig);
    let updated = if clean.is_empty() {
        build_hosts_block(true)
    } else if clean.ends_with('\n') {
        format!("{}{}", clean, build_hosts_block(true))
    } else {
        format!("{}\n{}", clean, build_hosts_block(false))
    };
    fs::write(path, updated.as_bytes()).map_err(|e| format!("write hosts {:?}: {}", path, e))
}

/// Removes the Beacon AI domain sinkhole block from the hosts file.
pub fn remove_hosts_block_at(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }
    let orig = fs::read_to_string(path).map_err(|e| format!("read hosts {:?}: {}", path, e))?;
    if !orig.contains(HOSTS_BEGIN) {
        return Ok(());
    }
    let restored = strip_hosts_block(&orig);
    fs::write(path, restored.as_bytes()).map_err(|e| format!("write hosts {:?}: {}", path, e))
}

pub fn apply_hosts_block() -> Result<(), String> {
    apply_hosts_block_at(&hosts_path())
}

pub fn remove_hosts_block() -> Result<(), String> {
    remove_hosts_block_at(&hosts_path())
}

/// Generates Linux nftables rules for dedicated table inet beacon_kill:
/// Inbound + Outbound + Forward default-deny air-gap (IPv4 + IPv6, loopback allowed).
pub fn generate_nftables_rules(allow_lan: bool) -> String {
    let lan_in = if allow_lan {
        "        ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n        ip6 saddr { fe80::/10, fc00::/7 } accept\n"
    } else {
        ""
    };
    let lan_out = if allow_lan {
        "        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n        ip6 daddr { fe80::/10, fc00::/7 } accept\n"
    } else {
        ""
    };
    format!(
        "table inet beacon_kill {{\n\
         \x20   chain input {{\n\
         \x20       type filter hook input priority 0; policy drop;\n\
         \x20       iif \"lo\" accept\n\
         {lan_in}\
         \x20   }}\n\
         \x20   chain output {{\n\
         \x20       type filter hook output priority 0; policy drop;\n\
         \x20       oif \"lo\" accept\n\
         {lan_out}\
         \x20   }}\n\
         \x20   chain forward {{\n\
         \x20       type filter hook forward priority 0; policy drop;\n\
         \x20   }}\n\
         }}\n"
    )
}

/// Generates Windows netsh advfirewall persistent rules (BeaconAIKillSwitch_*)
/// covering IPv4 + IPv6 inbound & outbound air-gap, surviving reboot.
pub fn generate_windows_netsh_commands(allow_lan: bool) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    for dir in ["in", "out"] {
        cmds.push(vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name=BeaconAIKillSwitch_AllowLoopback_{}", dir),
            format!("dir={}", dir),
            "action=allow".into(),
            "remoteip=127.0.0.0/8,::1".into(),
            "profile=any".into(),
            "enable=yes".into(),
        ]);
        if allow_lan {
            cmds.push(vec![
                "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
                format!("name=BeaconAIKillSwitch_AllowLAN_{}", dir),
                format!("dir={}", dir),
                "action=allow".into(),
                "remoteip=10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fe80::/10,fc00::/7".into(),
                "profile=any".into(),
                "enable=yes".into(),
            ]);
        }
        cmds.push(vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name=BeaconAIKillSwitch_BlockAll_{}", dir),
            format!("dir={}", dir),
            "action=block".into(),
            "remoteip=0.0.0.0-126.255.255.255,128.0.0.0-255.255.255.255,::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".into(),
            "profile=any".into(),
            "enable=yes".into(),
        ]);
    }
    cmds
}

pub fn generate_windows_netsh_cleanup_commands() -> Vec<Vec<String>> {
    let names = [
        "BeaconAIKillSwitch_AllowLoopback_in",
        "BeaconAIKillSwitch_AllowLoopback_out",
        "BeaconAIKillSwitch_AllowLAN_in",
        "BeaconAIKillSwitch_AllowLAN_out",
        "BeaconAIKillSwitch_BlockAll_in",
        "BeaconAIKillSwitch_BlockAll_out",
    ];
    names
        .iter()
        .map(|n| {
            vec![
                "advfirewall".into(),
                "firewall".into(),
                "delete".into(),
                "rule".into(),
                format!("name={}", n),
            ]
        })
        .collect()
}

/// Generates macOS dedicated pf anchor rules (com.beaconfirewall.killswitch).
/// Never edits /etc/pf.conf.
pub fn generate_macos_pf_rules(allow_lan: bool) -> String {
    let mut s = String::new();
    s.push_str("pass quick on lo0 all\n");
    if allow_lan {
        s.push_str("pass quick from { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } to any\n");
        s.push_str("pass quick from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }\n");
        s.push_str("pass quick inet6 from { fe80::/10, fc00::/7 } to any\n");
        s.push_str("pass quick inet6 from any to { fe80::/10, fc00::/7 }\n");
    }
    s.push_str("block drop in all\n");
    s.push_str("block drop out all\n");
    s
}

/// Applies the OS-level inbound + outbound firewall air-gap.
pub fn apply_firewall_airgap(allow_lan: bool, dry_run: bool) -> Result<bool, String> {
    if dry_run {
        return Ok(false);
    }
    if std::env::var("BEACON_SKIP_OS_FIREWALL").ok().as_deref() == Some("1") {
        return Err("OS firewall air-gap skipped via BEACON_SKIP_OS_FIREWALL=1".to_string());
    }
    #[cfg(target_os = "linux")]
    {
        let rules = generate_nftables_rules(allow_lan);
        let mut child = Command::new("nft")
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("nftables unavailable ({}); requires root + nft", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(rules.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| format!("nft wait failed: {}", e))?;
        if out.status.success() {
            Ok(true)
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(format!("OS firewall air-gap requires root privileges (nft: {})", err))
        }
    }
    #[cfg(windows)]
    {
        // Try Windows Filtering Platform (WFP) boot-time + persistent filters first
        if crate::killswitch::wfp::wfp_apply(crate::killswitch::state::KillMode::FullLockdown, false).is_ok() {
            return Ok(true);
        }
        // Graceful fallback to persistent netsh advfirewall rules
        let cmds = generate_windows_netsh_commands(allow_lan);
        for args in cmds {
            let out = Command::new("netsh")
                .args(&args)
                .output()
                .map_err(|e| format!("netsh failed: {}", e))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                let out_s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return Err(format!(
                    "OS firewall air-gap requires Administrator privileges (netsh: {} {})",
                    err, out_s
                ));
            }
        }
        Ok(true)
    }
    #[cfg(target_os = "macos")]
    {
        let rules = generate_macos_pf_rules(allow_lan);
        let mut child = Command::new("pfctl")
            .args(["-a", "com.beaconfirewall.killswitch", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("pfctl unavailable: {}", e))?;
        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write;
            let _ = stdin.write_all(rules.as_bytes());
        }
        let out = child.wait_with_output().map_err(|e| format!("pfctl wait failed: {}", e))?;
        if out.status.success() {
            let _ = Command::new("pfctl").arg("-e").output();
            Ok(true)
        } else {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            Err(format!("OS firewall air-gap requires root privileges (pfctl: {})", err))
        }
    }
}

/// Removes ONLY Beacon's own OS firewall rules.
pub fn remove_firewall_airgap() -> Result<(), String> {
    if std::env::var("BEACON_SKIP_OS_FIREWALL").ok().as_deref() == Some("1") {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("nft")
            .args(["delete", "table", "inet", "beacon_kill"])
            .output();
        match out {
            Ok(o) if o.status.success() => Ok(()),
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                if err.contains("No such file") || err.contains("does not exist") {
                    Ok(())
                } else {
                    Err(format!("nft cleanup: {}", err))
                }
            }
            Err(_) => Ok(()),
        }
    }
    #[cfg(windows)]
    {
        let _ = crate::killswitch::wfp::wfp_remove_all(false);
        for args in generate_windows_netsh_cleanup_commands() {
            let _ = Command::new("netsh").args(&args).output();
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("pfctl")
            .args(["-a", "com.beaconfirewall.killswitch", "-F", "all"])
            .output();
        Ok(())
    }
}

/// Stops WSL, Docker containers, and local VMs in Full Lockdown (unless --keep-vms or --dry-run).
pub fn shutdown_vms_and_containers(keep_vms: bool, dry_run: bool) -> (Vec<String>, Vec<String>) {
    if keep_vms || dry_run {
        return (Vec::new(), Vec::new());
    }
    if std::env::var("BEACON_SKIP_VM_SHUTDOWN").ok().as_deref() == Some("1") {
        return (Vec::new(), Vec::new());
    }
    let mut stopped = Vec::new();
    let mut warnings = Vec::new();

    #[cfg(windows)]
    {
        if let Ok(o) = Command::new("wsl").arg("--shutdown").output() {
            if o.status.success() {
                stopped.push("wsl".to_string());
            }
        }
    }

    if let Ok(ps) = Command::new("docker").args(["ps", "-q"]).output() {
        if ps.status.success() {
            let ids: Vec<String> = String::from_utf8_lossy(&ps.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !ids.is_empty() {
                let mut args = vec!["stop".to_string(), "-t".to_string(), "2".to_string()];
                args.extend(ids.iter().cloned());
                match Command::new("docker").args(&args).output() {
                    Ok(o) if o.status.success() => stopped.push(format!("docker({})", ids.len())),
                    Ok(o) => warnings.push(format!(
                        "docker stop failed: {}",
                        String::from_utf8_lossy(&o.stderr).trim()
                    )),
                    Err(e) => warnings.push(format!("docker stop error: {}", e)),
                }
            }
        }
    }

    if let Ok(ps) = Command::new("podman").args(["ps", "-q"]).output() {
        if ps.status.success() {
            let ids: Vec<String> = String::from_utf8_lossy(&ps.stdout)
                .lines()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if !ids.is_empty() {
                let _ = Command::new("podman").args(["stop", "-a", "-t", "2"]).output();
                stopped.push(format!("podman({})", ids.len()));
            }
        }
    }

    (stopped, warnings)
}

#[derive(Debug, Clone)]
pub struct NetRecoveryReport {
    pub dry_run: bool,
    pub wfp_detail: String,
    pub firewall_cleared: bool,
    pub hosts_cleared: bool,
    pub warnings: Vec<String>,
}

/// Emergency atomic network recovery: wipes Beacon's WFP provider/sublayer/filters,
/// Beacon's OS firewall rules (netsh/nft/pf), and Beacon's hosts-file block without
/// touching Windows Defender Firewall or third-party rules.
pub fn recover_all_network(dry_run: bool) -> NetRecoveryReport {
    if dry_run {
        return NetRecoveryReport {
            dry_run: true,
            wfp_detail: crate::killswitch::wfp::format_recovery_dry_run_plan(),
            firewall_cleared: false,
            hosts_cleared: false,
            warnings: Vec::new(),
        };
    }
    let mut warnings = Vec::new();
    let wfp_detail = match crate::killswitch::wfp::wfp_remove_all(false) {
        Ok(r) => r.detail,
        Err(e) => {
            warnings.push(e.clone());
            e
        }
    };
    let firewall_cleared = match remove_firewall_airgap() {
        Ok(()) => true,
        Err(e) => {
            warnings.push(e);
            false
        }
    };
    let hosts_cleared = match remove_hosts_block() {
        Ok(()) => true,
        Err(e) => {
            warnings.push(e);
            false
        }
    };
    NetRecoveryReport {
        dry_run: false,
        wfp_detail,
        firewall_cleared,
        hosts_cleared,
        warnings,
    }
}
