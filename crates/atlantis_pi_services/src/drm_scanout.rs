//! # Pure-Rust Linux DRM/KMS Direct Scanout Prober (`atlantis_pi_services::drm_scanout`)
//!
//! Queries `/dev/dri/card*` and `/dev/dri/renderD*` directly via Linux kernel `ioctl`s without
//! linking external `libdrm`/`libgbm` C dev libraries, enabling headless render-node discovery
//! and Raspberry Pi / SBC kiosk dumb-buffer direct scanout verification.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DrmNodeInfo {
    pub path: String,
    pub is_render_node: bool,
    pub driver_name: String,
    pub driver_desc: String,
    pub supports_dumb_buffer: bool,
    pub supports_prime: bool,
    pub supports_atomic: bool,
    pub connector_count: u32,
    pub crtc_count: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DrmScanoutReport {
    pub nodes: Vec<DrmNodeInfo>,
    pub headless_render_nodes: Vec<String>,
    pub scanout_capable_cards: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DrmDumbScanoutConfig {
    pub card_path: String,
    pub width: u32,
    pub height: u32,
    pub bpp: u32,
    pub format_fourcc: String,
}

pub struct DrmDumbBufferProbe;

#[cfg(target_os = "linux")]
mod linux_drm {
    use super::*;
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_void};
    use std::path::Path;

    const DRM_IOCTL_VERSION: u64 = 0xc040_6400;
    const DRM_IOCTL_GET_CAP: u64 = 0xc010_640c;
    const DRM_IOCTL_MODE_GETRESOURCES: u64 = 0xc040_64a0;
    const DRM_IOCTL_MODE_CREATE_DUMB: u64 = 0xc020_64b2;
    const DRM_IOCTL_MODE_DESTROY_DUMB: u64 = 0xc004_64b4;

    const DRM_CAP_DUMB_BUFFER: u64 = 0x1;
    const DRM_CAP_PRIME: u64 = 0x5;
    const DRM_CAP_ADDFB2_MODIFIERS: u64 = 0x10;

    #[repr(C)]
    struct DrmVersion {
        version_major: c_int,
        version_minor: c_int,
        version_patchlevel: c_int,
        name_len: usize,
        name: *mut c_char,
        date_len: usize,
        date: *mut c_char,
        desc_len: usize,
        desc: *mut c_char,
    }

    #[repr(C)]
    struct DrmGetCap {
        capability: u64,
        value: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct DrmModeCardRes {
        fb_id_ptr: u64,
        crtc_id_ptr: u64,
        connector_id_ptr: u64,
        encoder_id_ptr: u64,
        count_fbs: u32,
        count_crtcs: u32,
        count_connectors: u32,
        count_encoders: u32,
        min_width: u32,
        max_width: u32,
        min_height: u32,
        max_height: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct DrmModeCreateDumb {
        height: u32,
        width: u32,
        bpp: u32,
        flags: u32,
        handle: u32,
        pitch: u32,
        size: u64,
    }

    #[repr(C)]
    struct DrmModeDestroyDumb {
        handle: u32,
    }

    struct FdGuard(c_int);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.0 >= 0 {
                unsafe {
                    libc::close(self.0);
                }
            }
        }
    }

    fn open_drm_fd(path: &str, prefer_rw: bool) -> Option<FdGuard> {
        let c_path = CString::new(path).ok()?;
        let flags = if prefer_rw {
            libc::O_RDWR | libc::O_CLOEXEC
        } else {
            libc::O_RDONLY | libc::O_CLOEXEC
        };
        let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
        if fd >= 0 {
            return Some(FdGuard(fd));
        }
        if prefer_rw {
            let ro_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
            if ro_fd >= 0 {
                return Some(FdGuard(ro_fd));
            }
        }
        None
    }

    fn query_version(fd: c_int) -> (String, String) {
        let mut name_buf = vec![0u8; 64];
        let mut date_buf = vec![0u8; 64];
        let mut desc_buf = vec![0u8; 128];

        let mut ver = DrmVersion {
            version_major: 0,
            version_minor: 0,
            version_patchlevel: 0,
            name_len: name_buf.len(),
            name: name_buf.as_mut_ptr() as *mut c_char,
            date_len: date_buf.len(),
            date: date_buf.as_mut_ptr() as *mut c_char,
            desc_len: desc_buf.len(),
            desc: desc_buf.as_mut_ptr() as *mut c_char,
        };

        let rc = unsafe {
            libc::ioctl(
                fd,
                DRM_IOCTL_VERSION as _,
                &mut ver as *mut _ as *mut c_void,
            )
        };
        if rc < 0 {
            return ("unknown".into(), "ioctl unavailable".into());
        }

        let name_len = ver.name_len.min(name_buf.len());
        let desc_len = ver.desc_len.min(desc_buf.len());
        let name = String::from_utf8_lossy(&name_buf[..name_len])
            .trim_end_matches('\0')
            .to_string();
        let desc = String::from_utf8_lossy(&desc_buf[..desc_len])
            .trim_end_matches('\0')
            .to_string();
        (
            if name.is_empty() {
                "unknown".into()
            } else {
                name
            },
            desc,
        )
    }

    fn get_cap(fd: c_int, cap: u64) -> bool {
        let mut req = DrmGetCap {
            capability: cap,
            value: 0,
        };
        let rc = unsafe {
            libc::ioctl(
                fd,
                DRM_IOCTL_GET_CAP as _,
                &mut req as *mut _ as *mut c_void,
            )
        };
        rc == 0 && req.value != 0
    }

    fn get_resources(fd: c_int) -> (u32, u32) {
        let mut res = DrmModeCardRes::default();
        let rc = unsafe {
            libc::ioctl(
                fd,
                DRM_IOCTL_MODE_GETRESOURCES as _,
                &mut res as *mut _ as *mut c_void,
            )
        };
        if rc == 0 {
            (res.count_connectors, res.count_crtcs)
        } else {
            (0, 0)
        }
    }

    pub fn probe_drm_nodes() -> DrmScanoutReport {
        let mut report = DrmScanoutReport::default();
        let dri_dir = Path::new("/dev/dri");
        let Ok(entries) = std::fs::read_dir(dri_dir) else {
            return report;
        };

        let mut paths: Vec<(String, bool)> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("card") || name.starts_with("renderD") {
                    Some((
                        e.path().to_string_lossy().to_string(),
                        name.starts_with("renderD"),
                    ))
                } else {
                    None
                }
            })
            .collect();
        paths.sort_by(|a, b| a.0.cmp(&b.0));

        for (path, is_render_node) in paths {
            let Some(guard) = open_drm_fd(&path, false) else {
                continue;
            };
            let (driver_name, driver_desc) = query_version(guard.0);
            let supports_dumb_buffer = get_cap(guard.0, DRM_CAP_DUMB_BUFFER);
            let supports_prime = get_cap(guard.0, DRM_CAP_PRIME);
            let supports_atomic = get_cap(guard.0, DRM_CAP_ADDFB2_MODIFIERS);
            let (connector_count, crtc_count) = if is_render_node {
                (0, 0)
            } else {
                get_resources(guard.0)
            };

            if is_render_node {
                report.headless_render_nodes.push(path.clone());
            } else if supports_dumb_buffer {
                report.scanout_capable_cards.push(path.clone());
            }

            report.nodes.push(DrmNodeInfo {
                path,
                is_render_node,
                driver_name,
                driver_desc,
                supports_dumb_buffer,
                supports_prime,
                supports_atomic,
                connector_count,
                crtc_count,
            });
        }

        report
    }

    pub fn try_allocate_and_release(
        card_path: &str,
        width: u32,
        height: u32,
    ) -> Result<DrmDumbScanoutConfig, String> {
        let guard = open_drm_fd(card_path, true).ok_or_else(|| {
            format!(
                "Cannot open DRM node {} (permissions or missing device)",
                card_path
            )
        })?;

        let mut create = DrmModeCreateDumb {
            height: height.max(64),
            width: width.max(64),
            bpp: 32,
            ..Default::default()
        };

        let rc = unsafe {
            libc::ioctl(
                guard.0,
                DRM_IOCTL_MODE_CREATE_DUMB as _,
                &mut create as *mut _ as *mut c_void,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!(
                "DRM_IOCTL_MODE_CREATE_DUMB failed on {}: {}",
                card_path, err
            ));
        }

        let mut destroy = DrmModeDestroyDumb {
            handle: create.handle,
        };
        unsafe {
            libc::ioctl(
                guard.0,
                DRM_IOCTL_MODE_DESTROY_DUMB as _,
                &mut destroy as *mut _ as *mut c_void,
            );
        }

        Ok(DrmDumbScanoutConfig {
            card_path: card_path.to_string(),
            width: create.width,
            height: create.height,
            bpp: create.bpp,
            format_fourcc: "XR24".to_string(),
        })
    }
}

/// Probes local `/dev/dri/card*` and `/dev/dri/renderD*` nodes for DRM/KMS & headless compute capability.
pub fn probe_drm_nodes() -> DrmScanoutReport {
    #[cfg(target_os = "linux")]
    {
        linux_drm::probe_drm_nodes()
    }
    #[cfg(not(target_os = "linux"))]
    {
        DrmScanoutReport::default()
    }
}

impl DrmDumbBufferProbe {
    /// Attempts to allocate and immediately release a 32bpp dumb scanout framebuffer on `card_path`.
    /// Gracefully returns `Err` when DRM master/permissions are not held on desktop hosts.
    pub fn try_allocate_and_release(
        card_path: &str,
        width: u32,
        height: u32,
    ) -> Result<DrmDumbScanoutConfig, String> {
        #[cfg(target_os = "linux")]
        {
            linux_drm::try_allocate_and_release(card_path, width, height)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (card_path, width, height);
            Err("DRM/KMS dumb buffer scanout is only supported on Linux hosts".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_drm_probe_runs_safely_on_host() {
        let report = probe_drm_nodes();
        if std::path::Path::new("/dev/dri").exists() {
            // Even in restricted containers, probing must not panic and should return coherent vectors
            for node in &report.nodes {
                assert!(!node.path.is_empty());
                assert!(!node.driver_name.is_empty());
            }
            if let Some(card) = report.scanout_capable_cards.first() {
                // On desktop sessions without DRM master, this may return Err(EACCES/EPERM) cleanly.
                let _ = DrmDumbBufferProbe::try_allocate_and_release(card, 1280, 720);
            }
        }
    }
}
