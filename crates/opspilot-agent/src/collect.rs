//! Host information and the metric sample sent with every heartbeat (ADR-008).

use opspilot_core::protocol::{Disk, HostInfo, MetricSample};
use std::time::Instant;
use sysinfo::{Disks, Networks, System};

pub fn host_info() -> HostInfo {
    HostInfo {
        hostname: System::host_name().unwrap_or_default(),
        os: System::long_os_version().unwrap_or_else(|| std::env::consts::OS.to_string()),
        kernel: System::kernel_version().unwrap_or_default(),
        arch: System::cpu_arch(),
        agent_version: opspilot_core::VERSION.to_string(),
        protocol: opspilot_core::protocol::PROTOCOL,
    }
}

/// Keeps the previous readings that rates (CPU, network) are computed against.
pub struct Sampler {
    sys: System,
    nets: Networks,
    disks: Disks,
    last: Instant,
}

/// File systems that are not real storage.
fn pseudo_fs(fs: &str) -> bool {
    matches!(
        fs,
        "tmpfs"
            | "devtmpfs"
            | "overlay"
            | "squashfs"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "devfs"
            | "autofs"
            | "efivarfs"
            | "ramfs"
    )
}

impl Sampler {
    pub fn new() -> Sampler {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        Sampler {
            sys,
            nets: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            last: Instant::now(),
        }
    }

    pub fn sample(&mut self) -> MetricSample {
        let dt = self.last.elapsed().as_secs_f64().max(0.001);
        self.last = Instant::now();
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.nets.refresh(true);
        self.disks.refresh(true);
        let (rx, tx) = self
            .nets
            .iter()
            .filter(|(name, _)| !name.starts_with("lo") && !name.contains("Loopback"))
            .fold((0u64, 0u64), |(r, t), (_, d)| {
                (r + d.received(), t + d.transmitted())
            });
        let mut seen = std::collections::BTreeSet::new();
        let disks = self
            .disks
            .iter()
            .filter(|d| !pseudo_fs(&d.file_system().to_string_lossy()) && d.total_space() > 0)
            .filter(|d| seen.insert(d.mount_point().to_path_buf()))
            .map(|d| Disk {
                mount: d.mount_point().to_string_lossy().into_owned(),
                used: d.total_space().saturating_sub(d.available_space()),
                total: d.total_space(),
            })
            .take(32)
            .collect();
        let load = System::load_average();
        MetricSample {
            cpu_pct: self.sys.global_cpu_usage() as f64,
            mem_used: self.sys.used_memory(),
            mem_total: self.sys.total_memory(),
            swap_used: self.sys.used_swap(),
            swap_total: self.sys.total_swap(),
            load1: load.one,
            load5: load.five,
            load15: load.fifteen,
            uptime_secs: System::uptime(),
            net_rx_bps: rx as f64 / dt,
            net_tx_bps: tx as f64 / dt,
            process_count: 0,
            disks,
        }
    }
}

#[cfg(test)]
mod tests {
    /// The real collection path on this machine: values are plausible.
    #[test]
    fn samples_this_host() {
        let mut s = super::Sampler::new();
        std::thread::sleep(std::time::Duration::from_millis(250));
        let m = s.sample();
        assert!(m.mem_total > 0 && m.mem_used <= m.mem_total, "{m:?}");
        assert!((0.0..=100.0).contains(&m.cpu_pct), "{m:?}");
        assert!(
            !m.disks.is_empty() && m.disks.iter().all(|d| d.used <= d.total),
            "{m:?}"
        );
        assert!(m.uptime_secs > 0);
        let h = super::host_info();
        assert!(!h.arch.is_empty() && h.protocol == opspilot_core::protocol::PROTOCOL);
    }
}
