// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

//! Linux seccomp sandboxing: `no_new_privs` plus a cBPF syscall blacklist
//! installed after bind, TUN setup, daemonize and privilege drop.
//!
//! The filter is a blacklist, not a whitelist: the datapath keeps working on
//! any kernel while clearly dangerous syscalls (module loading, mount,
//! ptrace, key management, ...) kill the process. `execve`/`execveat` are only
//! blocked when the configuration cannot spawn programs - hooks, device
//! scripts and beacon commands (`|cmd`) all fork/exec and would die on the
//! filter otherwise. Forked children inherit the filter in all cases.

use crate::config::Config;

/// Whether the configuration can spawn programs: device scripts, event hooks
/// and beacon commands (`|cmd`) all fork/exec `sh -c` children that inherit
/// the filter, so exec must stay allowed when they are configured.
pub fn needs_exec(config: &Config) -> bool {
    config.ifup.is_some()
        || config.ifdown.is_some()
        || config.hook.is_some()
        || !config.hooks.is_empty()
        || config.beacon_store.as_deref().map(|s| s.starts_with('|')).unwrap_or(false)
        || config.beacon_load.as_deref().map(|s| s.starts_with('|')).unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
pub fn apply(_enabled: bool, _allow_exec: bool) {
    // Other OS: nothing to do.
}

#[cfg(target_os = "linux")]
pub fn apply(enabled: bool, allow_exec: bool) {
    if !enabled {
        return;
    }
    match apply_linux(allow_exec) {
        Ok(()) => {
            if allow_exec {
                info!("seccomp: no_new_privs + syscall blacklist (exec allowed: hooks/scripts configured)");
            } else {
                info!("seccomp: no_new_privs + syscall blacklist including exec");
            }
        }
        Err(err) => warn!("seccomp not applied: {}", err),
    }
}

#[cfg(target_os = "linux")]
fn apply_linux(allow_exec: bool) -> Result<(), String> {
    let arch = audit_arch()?;
    let mut filter = Vec::new();
    // seccomp_data.arch is at offset 4; kill the process when the syscall ABI
    // does not match the expected arch (jt=1 skips the kill on match)
    filter.push(bpf(bpf_class::LD | bpf_class::W | bpf_class::ABS, 0, 0, 4));
    filter.push(bpf(bpf_class::JMP | bpf_class::JEQ | bpf_class::K, 1, 0, arch));
    filter.push(bpf(bpf_class::RET | bpf_class::K, 0, 0, seccomp_ret::KILL_PROCESS));
    // seccomp_data.nr is at offset 0
    filter.push(bpf(bpf_class::LD | bpf_class::W | bpf_class::ABS, 0, 0, 0));
    for nr in blocked_syscalls(allow_exec) {
        // jt=0 falls through to the kill, jf=1 skips it for non-matching nr
        filter.push(bpf(bpf_class::JMP | bpf_class::JEQ | bpf_class::K, 0, 1, nr as u32));
        filter.push(bpf(bpf_class::RET | bpf_class::K, 0, 0, seccomp_ret::KILL_PROCESS));
    }
    filter.push(bpf(bpf_class::RET | bpf_class::K, 0, 0, seccomp_ret::ALLOW));

    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut bpf_prog: Vec<libc::sock_filter> =
            filter.iter().map(|f| libc::sock_filter { code: f.0, jt: f.1, jf: f.2, k: f.3 }).collect();
        let prog = libc::sock_fprog { len: bpf_prog.len() as u16, filter: bpf_prog.as_mut_ptr() };
        if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &prog as *const _) != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
    }
    Ok(())
}

/// Audit arch of the running task for the arch sanity check in the filter.
/// Covers every arch the release pipeline builds plus common server arches.
#[cfg(target_os = "linux")]
fn audit_arch() -> Result<u32, String> {
    #[cfg(target_arch = "x86_64")]
    {
        Ok(0xC000_003E)
    }
    #[cfg(target_arch = "x86")]
    {
        Ok(0x4000_0003)
    }
    #[cfg(target_arch = "aarch64")]
    {
        Ok(0xC000_00B7)
    }
    #[cfg(all(target_arch = "arm", target_endian = "little"))]
    {
        Ok(0x4000_0028)
    }
    #[cfg(target_arch = "riscv64")]
    {
        Ok(0xC000_00F3)
    }
    #[cfg(target_arch = "s390x")]
    {
        Ok(0x8000_0016)
    }
    #[cfg(all(target_arch = "powerpc64", target_endian = "little"))]
    {
        Ok(0xC000_0015)
    }
    #[cfg(target_arch = "loongarch64")]
    {
        Ok(0xC000_0102)
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "aarch64",
        all(target_arch = "arm", target_endian = "little"),
        target_arch = "riscv64",
        target_arch = "s390x",
        all(target_arch = "powerpc64", target_endian = "little"),
        target_arch = "loongarch64"
    )))]
    {
        Err("seccomp: unsupported architecture".into())
    }
}

/// Syscalls that always kill the process; exec is conditional.
#[cfg(target_os = "linux")]
fn blocked_syscalls(allow_exec: bool) -> Vec<libc::c_long> {
    let mut list: Vec<libc::c_long> = vec![
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_reboot,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_kexec_load,
        libc::SYS_bpf,
        libc::SYS_userfaultfd,
        libc::SYS_perf_event_open,
        libc::SYS_syslog,
        libc::SYS_acct,
        libc::SYS_clock_settime,
        libc::SYS_chroot,
        libc::SYS_pivot_root,
        libc::SYS_sethostname,
        libc::SYS_setdomainname,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_keyctl,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
        libc::SYS_kcmp,
        libc::SYS_open_by_handle_at,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_fanotify_init,
        libc::SYS_move_pages,
        libc::SYS_quotactl,
    ];
    if !allow_exec {
        list.extend([libc::SYS_execve, libc::SYS_execveat]);
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
    list.push(libc::SYS_modify_ldt);
    #[cfg(not(target_arch = "aarch64"))]
    list.push(libc::SYS_settimeofday);
    // kexec_file_load only exists on x86_64, ppc64 and s390; libc only
    // defines the constant where the kernel implements it
    #[cfg(target_arch = "x86_64")]
    list.push(libc::SYS_kexec_file_load);
    list
}

#[cfg(target_os = "linux")]
mod bpf_class {
    pub const LD: u16 = 0x00;
    pub const JMP: u16 = 0x05;
    pub const RET: u16 = 0x06;
    pub const W: u16 = 0x00;
    pub const ABS: u16 = 0x20;
    pub const JEQ: u16 = 0x10;
    pub const K: u16 = 0x00;
}

#[cfg(target_os = "linux")]
mod seccomp_ret {
    pub const KILL_PROCESS: u32 = 0x8000_0000;
    pub const ALLOW: u32 = 0x7fff_0000;
}

#[cfg(target_os = "linux")]
fn bpf(code: u16, jt: u8, jf: u8, k: u32) -> (u16, u8, u8, u32) {
    (code, jt, jf, k)
}

#[cfg(test)]
mod tests {
    #[test]
    #[cfg(target_os = "linux")]
    fn blocklist_exec_gating() {
        assert!(super::blocked_syscalls(false).contains(&libc::SYS_execve));
        assert!(!super::blocked_syscalls(true).contains(&libc::SYS_execve));
        // The datapath must never be blocked
        for nr in [
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_recvfrom,
            libc::SYS_sendto,
            libc::SYS_epoll_wait,
            libc::SYS_clone,
        ] {
            assert!(!super::blocked_syscalls(false).contains(&nr), "syscall {} must stay allowed", nr);
        }
    }
}
