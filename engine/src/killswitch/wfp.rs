//! Windows Filtering Platform (WFP) Boot-Time + Persistent Firewall Filters
//! with Safe Atomic Recovery, pure std Rust, zero external crates.
//!
//! Uses runtime dynamic loading (LoadLibraryA("fwpuclnt.dll") + GetProcAddress)
//! on Windows so x86_64-pc-windows-gnu cross-compilation needs zero extra link libs.
//! All 64-bit Windows ABI struct layouts (#[repr(C)]) are verified against the
//! Windows SDK fwpmtypes.h / fwptypes.h definitions.

use std::ffi::c_void;

use crate::killswitch::state::KillMode;

// ---------------------------------------------------------------------------
// 64-bit Windows WFP ABI Structs (#[repr(C)], verified against Windows SDK)
// ---------------------------------------------------------------------------

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

impl Guid {
    pub const fn new(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> Self {
        Self { data1: d1, data2: d2, data3: d3, data4: d4 }
    }

    pub const fn zero() -> Self {
        Self::new(0, 0, 0, [0; 8])
    }

    pub fn format_braced(&self) -> String {
        format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpByteBlob {
    pub size: u32,
    pub data: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmDisplayData0 {
    pub name: *mut u16,
    pub description: *mut u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmSession0 {
    pub session_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub txn_wait_timeout_in_m_sec: u32,
    pub process_id: u32,
    pub sid: *mut c_void,
    pub username: *mut u16,
    pub kernel_mode: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmProvider0 {
    pub provider_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub provider_data: FwpByteBlob,
    pub service_name: *mut u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmSublayer0 {
    pub sub_layer_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub provider_key: *mut Guid,
    pub provider_data: FwpByteBlob,
    pub weight: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpV4AddrAndMask {
    pub addr: u32,
    pub mask: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpV6AddrAndMask {
    pub addr: [u8; 16],
    pub prefix_length: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union FwpValueUnion {
    pub uint8: u8,
    pub uint16: u16,
    pub uint32: u32,
    pub uint64_ptr: *mut u64,
    pub v4_addr_mask: *mut FwpV4AddrAndMask,
    pub v6_addr_mask: *mut FwpV6AddrAndMask,
    pub ptr: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpValue0 {
    pub value_type: u32,
    pub value: FwpValueUnion,
}

pub type FwpConditionValue0 = FwpValue0;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmFilterCondition0 {
    pub field_key: Guid,
    pub match_type: u32,
    pub condition_value: FwpConditionValue0,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmAction0 {
    pub action_type: u32,
    pub filter_type_or_callout: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union FwpmFilterContextUnion {
    pub raw_context: u64,
    pub provider_context_key: Guid,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmFilter0 {
    pub filter_key: Guid,
    pub display_data: FwpmDisplayData0,
    pub flags: u32,
    pub provider_key: *mut Guid,
    pub provider_data: FwpByteBlob,
    pub layer_key: Guid,
    pub sub_layer_key: Guid,
    pub weight: FwpValue0,
    pub num_filter_conditions: u32,
    pub filter_condition: *mut FwpmFilterCondition0,
    pub action: FwpmAction0,
    pub context: FwpmFilterContextUnion,
    pub reserved: *mut Guid,
    pub filter_id: u64,
    pub effective_weight: FwpValue0,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FwpmFilterEnumTemplate0 {
    pub provider_key: *mut Guid,
    pub layer_key: Guid,
    pub enum_type: u32,
    pub flags: u32,
    pub provider_context_template: *mut c_void,
    pub num_filter_conditions: u32,
    pub filter_condition: *mut FwpmFilterCondition0,
    pub action_mask: u32,
    pub callout_key: *mut Guid,
}

// ---------------------------------------------------------------------------
// Deterministic Beacon Firewall WFP Provider, Sublayer & Filter GUIDs
// ---------------------------------------------------------------------------

/// Beacon Firewall Kill Switch WFP Provider GUID
pub const BEACON_WFP_PROVIDER_GUID: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x00, 0x00, 0x01],
);

/// Beacon Firewall Kill Switch WFP Sublayer GUID (weight 0xFFFF)
pub const BEACON_WFP_SUBLAYER_GUID: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x00, 0x00, 0x02],
);

pub const BEACON_WFP_SUBLAYER_WEIGHT: u16 = 0xFFFF;

// Deterministic per-filter GUIDs (prevents duplicate or orphaned filters)
pub const FILTER_PERMIT_LOOPBACK_OUT_V4: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x01, 0x00, 0x01],
);
pub const FILTER_PERMIT_LOOPBACK_OUT_V6: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x01, 0x00, 0x02],
);
pub const FILTER_PERMIT_LOOPBACK_IN_V4: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x01, 0x00, 0x03],
);
pub const FILTER_PERMIT_LOOPBACK_IN_V6: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x01, 0x00, 0x04],
);
pub const FILTER_BLOCK_ALL_OUT_V4: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x02, 0x00, 0x01],
);
pub const FILTER_BLOCK_ALL_OUT_V6: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x02, 0x00, 0x02],
);
pub const FILTER_BLOCK_ALL_IN_V4: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x02, 0x00, 0x03],
);
pub const FILTER_BLOCK_ALL_IN_V6: Guid = Guid::new(
    0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x02, 0x00, 0x04],
);
pub const FILTER_BLOCK_AI_PORT_BASE_V4: u8 = 0x10;
pub const FILTER_BLOCK_AI_PORT_BASE_V6: u8 = 0x20;

/// Local AI server ports blocked in AI-Off mode
pub const AI_LOCAL_PORTS: &[u16] = &[11434, 1234, 8000, 8080, 5001];

pub fn ai_port_filter_guid(ipv6: bool, idx: u8) -> Guid {
    let tag = if ipv6 { FILTER_BLOCK_AI_PORT_BASE_V6 } else { FILTER_BLOCK_AI_PORT_BASE_V4 };
    Guid::new(0xB3AC_0F01, 0x4B11, 0x4D90, [0x9A, 0x10, 0xBE, 0xAC, 0x0F, 0x03, tag, idx])
}

// Well-known Microsoft Windows WFP Layer & Condition GUIDs
pub const FWPM_LAYER_ALE_AUTH_CONNECT_V4: Guid = Guid::new(
    0xc38d57d1, 0x05a7, 0x4c33, [0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82],
);
pub const FWPM_LAYER_ALE_AUTH_CONNECT_V6: Guid = Guid::new(
    0x4a72393b, 0x319f, 0x44bc, [0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4],
);
pub const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4: Guid = Guid::new(
    0xe1cd9fe7, 0xf4b5, 0x4273, [0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50],
);
pub const FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6: Guid = Guid::new(
    0xa3b42c97, 0x9f04, 0x4672, [0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f],
);
pub const FWPM_CONDITION_IP_REMOTE_ADDRESS: Guid = Guid::new(
    0xb235ae9a, 0x1d64, 0x49b8, [0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45],
);
pub const FWPM_CONDITION_IP_REMOTE_PORT: Guid = Guid::new(
    0xc35a604d, 0xd22b, 0x4e1a, [0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b],
);

// WFP Constants
pub const FWPM_PROVIDER_FLAG_PERSISTENT: u32 = 0x0000_0001;
pub const FWPM_SUBLAYER_FLAG_PERSISTENT: u32 = 0x0000_0001;
pub const FWPM_FILTER_FLAG_PERSISTENT: u32 = 0x0000_0001;
pub const FWPM_FILTER_FLAG_BOOTTIME: u32 = 0x0000_0002;
pub const FWP_ACTION_BLOCK: u32 = 0x0000_1001;
pub const FWP_ACTION_PERMIT: u32 = 0x0000_1002;
pub const FWP_UINT8: u32 = 1;
pub const FWP_UINT16: u32 = 2;
pub const FWP_V4_ADDR_MASK: u32 = 0x0000_0100;
pub const FWP_V6_ADDR_MASK: u32 = 0x0000_0101;
pub const FWP_MATCH_EQUAL: u32 = 0;

/// Filter weights (FWP_UINT8: higher number strictly wins evaluation in our sublayer)
pub const WEIGHT_LOOPBACK_PERMIT: u8 = 15;
pub const WEIGHT_AI_PORT_BLOCK: u8 = 10;
pub const WEIGHT_BLOCK_ALL: u8 = 5;

// ---------------------------------------------------------------------------
// Declarative WFP Filter & Atomic Recovery Plans (cross-platform testable)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WfpConditionSpec {
    None,
    LoopbackV4,
    LoopbackV6,
    RemotePort(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WfpFilterSpec {
    pub key: Guid,
    pub name: String,
    pub layer_name: &'static str,
    pub layer_key: Guid,
    pub action: u32,
    pub weight: u8,
    pub flags: u32,
    pub condition: WfpConditionSpec,
}

#[derive(Debug, Clone)]
pub struct WfpPlan {
    pub mode: KillMode,
    pub provider_guid: Guid,
    pub sublayer_guid: Guid,
    pub sublayer_weight: u16,
    pub filters: Vec<WfpFilterSpec>,
}

#[derive(Debug, Clone)]
pub struct WfpRecoveryStep {
    pub order: u8,
    pub action: &'static str,
    pub target_guid: Guid,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct WfpRecoveryPlan {
    pub provider_guid: Guid,
    pub sublayer_guid: Guid,
    pub deterministic_filter_keys: Vec<Guid>,
    pub steps: Vec<WfpRecoveryStep>,
}

#[derive(Debug, Clone)]
pub struct WfpApplyReport {
    pub applied: bool,
    pub dry_run: bool,
    pub filters_installed: usize,
    pub boot_time_enabled: bool,
    pub persistent_enabled: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct WfpRecoveryReport {
    pub dry_run: bool,
    pub filters_removed: usize,
    pub sublayer_removed: bool,
    pub provider_removed: bool,
    pub detail: String,
}

pub fn all_deterministic_filter_keys() -> Vec<Guid> {
    let mut keys = vec![
        FILTER_PERMIT_LOOPBACK_OUT_V4,
        FILTER_PERMIT_LOOPBACK_OUT_V6,
        FILTER_PERMIT_LOOPBACK_IN_V4,
        FILTER_PERMIT_LOOPBACK_IN_V6,
        FILTER_BLOCK_ALL_OUT_V4,
        FILTER_BLOCK_ALL_OUT_V6,
        FILTER_BLOCK_ALL_IN_V4,
        FILTER_BLOCK_ALL_IN_V6,
    ];
    for i in 0..AI_LOCAL_PORTS.len() {
        keys.push(ai_port_filter_guid(false, i as u8));
        keys.push(ai_port_filter_guid(true, i as u8));
    }
    keys
}

/// Builds the deterministic WFP filter plan for the requested kill mode.
/// - FullLockdown: Boot-time + Persistent outbound & inbound default-deny air-gap
///   with higher-weight loopback permit rules (127.0.0.0/8 and ::1/128).
/// - AiOff: Persistent outbound block rules on known local AI ports (11434, 1234, 8000, 8080, 5001)
///   paired with the hosts-file AI domain sinkhole.
pub fn build_wfp_plan(mode: KillMode) -> WfpPlan {
    let mut filters = Vec::new();
    match mode {
        KillMode::FullLockdown => {
            let flags = FWPM_FILTER_FLAG_BOOTTIME | FWPM_FILTER_FLAG_PERSISTENT;
            // 1. Loopback PERMIT filters (weight 15 > block-all weight 5)
            filters.push(WfpFilterSpec {
                key: FILTER_PERMIT_LOOPBACK_OUT_V4,
                name: "Beacon Firewall Permit Loopback Outbound IPv4".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
                layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                action: FWP_ACTION_PERMIT,
                weight: WEIGHT_LOOPBACK_PERMIT,
                flags,
                condition: WfpConditionSpec::LoopbackV4,
            });
            filters.push(WfpFilterSpec {
                key: FILTER_PERMIT_LOOPBACK_OUT_V6,
                name: "Beacon Firewall Permit Loopback Outbound IPv6".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
                layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                action: FWP_ACTION_PERMIT,
                weight: WEIGHT_LOOPBACK_PERMIT,
                flags,
                condition: WfpConditionSpec::LoopbackV6,
            });
            filters.push(WfpFilterSpec {
                key: FILTER_PERMIT_LOOPBACK_IN_V4,
                name: "Beacon Firewall Permit Loopback Inbound IPv4".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
                layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                action: FWP_ACTION_PERMIT,
                weight: WEIGHT_LOOPBACK_PERMIT,
                flags,
                condition: WfpConditionSpec::LoopbackV4,
            });
            filters.push(WfpFilterSpec {
                key: FILTER_PERMIT_LOOPBACK_IN_V6,
                name: "Beacon Firewall Permit Loopback Inbound IPv6".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
                layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                action: FWP_ACTION_PERMIT,
                weight: WEIGHT_LOOPBACK_PERMIT,
                flags,
                condition: WfpConditionSpec::LoopbackV6,
            });
            // 2. Default-deny BLOCK ALL outbound + inbound (weight 5)
            filters.push(WfpFilterSpec {
                key: FILTER_BLOCK_ALL_OUT_V4,
                name: "Beacon Firewall Air-Gap Block Outbound IPv4".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
                layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                action: FWP_ACTION_BLOCK,
                weight: WEIGHT_BLOCK_ALL,
                flags,
                condition: WfpConditionSpec::None,
            });
            filters.push(WfpFilterSpec {
                key: FILTER_BLOCK_ALL_OUT_V6,
                name: "Beacon Firewall Air-Gap Block Outbound IPv6".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
                layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                action: FWP_ACTION_BLOCK,
                weight: WEIGHT_BLOCK_ALL,
                flags,
                condition: WfpConditionSpec::None,
            });
            filters.push(WfpFilterSpec {
                key: FILTER_BLOCK_ALL_IN_V4,
                name: "Beacon Firewall Air-Gap Block Inbound IPv4".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4",
                layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                action: FWP_ACTION_BLOCK,
                weight: WEIGHT_BLOCK_ALL,
                flags,
                condition: WfpConditionSpec::None,
            });
            filters.push(WfpFilterSpec {
                key: FILTER_BLOCK_ALL_IN_V6,
                name: "Beacon Firewall Air-Gap Block Inbound IPv6".into(),
                layer_name: "FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6",
                layer_key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                action: FWP_ACTION_BLOCK,
                weight: WEIGHT_BLOCK_ALL,
                flags,
                condition: WfpConditionSpec::None,
            });
        }
        KillMode::AiOff => {
            let flags = FWPM_FILTER_FLAG_PERSISTENT;
            for (idx, &port) in AI_LOCAL_PORTS.iter().enumerate() {
                filters.push(WfpFilterSpec {
                    key: ai_port_filter_guid(false, idx as u8),
                    name: format!("Beacon Firewall Block AI Port {} IPv4", port),
                    layer_name: "FWPM_LAYER_ALE_AUTH_CONNECT_V4",
                    layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    action: FWP_ACTION_BLOCK,
                    weight: WEIGHT_AI_PORT_BLOCK,
                    flags,
                    condition: WfpConditionSpec::RemotePort(port),
                });
                filters.push(WfpFilterSpec {
                    key: ai_port_filter_guid(true, idx as u8),
                    name: format!("Beacon Firewall Block AI Port {} IPv6", port),
                    layer_name: "FWPM_LAYER_ALE_AUTH_CONNECT_V6",
                    layer_key: FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    action: FWP_ACTION_BLOCK,
                    weight: WEIGHT_AI_PORT_BLOCK,
                    flags,
                    condition: WfpConditionSpec::RemotePort(port),
                });
            }
        }
    }
    WfpPlan {
        mode,
        provider_guid: BEACON_WFP_PROVIDER_GUID,
        sublayer_guid: BEACON_WFP_SUBLAYER_GUID,
        sublayer_weight: BEACON_WFP_SUBLAYER_WEIGHT,
        filters,
    }
}

/// Builds the safe atomic WFP recovery plan:
/// strictly scoped to BEACON_WFP_PROVIDER_GUID, removing filters -> sublayer -> provider
/// in a single transaction without touching Windows Defender Firewall or third-party rules.
pub fn build_recovery_plan() -> WfpRecoveryPlan {
    let keys = all_deterministic_filter_keys();
    let steps = vec![
        WfpRecoveryStep {
            order: 1,
            action: "FwpmTransactionBegin0",
            target_guid: BEACON_WFP_PROVIDER_GUID,
            description: "Open atomic WFP transaction scoped strictly to Beacon Firewall provider".into(),
        },
        WfpRecoveryStep {
            order: 2,
            action: "FwpmFilterEnum0+FwpmFilterDeleteById0+FwpmFilterDeleteByKey0",
            target_guid: BEACON_WFP_PROVIDER_GUID,
            description: format!(
                "Enumerate and delete ONLY filters owned by provider {} (plus {} deterministic keys)",
                BEACON_WFP_PROVIDER_GUID.format_braced(),
                keys.len()
            ),
        },
        WfpRecoveryStep {
            order: 3,
            action: "FwpmSubLayerDeleteByKey0",
            target_guid: BEACON_WFP_SUBLAYER_GUID,
            description: format!(
                "Delete Beacon Firewall sublayer {}",
                BEACON_WFP_SUBLAYER_GUID.format_braced()
            ),
        },
        WfpRecoveryStep {
            order: 4,
            action: "FwpmProviderDeleteByKey0",
            target_guid: BEACON_WFP_PROVIDER_GUID,
            description: format!(
                "Delete Beacon Firewall provider {}",
                BEACON_WFP_PROVIDER_GUID.format_braced()
            ),
        },
        WfpRecoveryStep {
            order: 5,
            action: "FwpmTransactionCommit0",
            target_guid: BEACON_WFP_PROVIDER_GUID,
            description: "Commit atomic WFP teardown (Windows Defender & third-party filters untouched)".into(),
        },
    ];
    WfpRecoveryPlan {
        provider_guid: BEACON_WFP_PROVIDER_GUID,
        sublayer_guid: BEACON_WFP_SUBLAYER_GUID,
        deterministic_filter_keys: keys,
        steps,
    }
}

pub fn format_dry_run_plan(mode: KillMode) -> String {
    let plan = build_wfp_plan(mode);
    let rec = build_recovery_plan();
    let mut out = String::new();
    out.push_str(&format!(
        "WFP Plan (mode={}, provider={}, sublayer={}, sublayer_weight=0x{:04X}):\n",
        plan.mode.as_str(),
        plan.provider_guid.format_braced(),
        plan.sublayer_guid.format_braced(),
        plan.sublayer_weight
    ));
    out.push_str("  Transaction: FwpmTransactionBegin0 -> install provider/sublayer/filters -> FwpmTransactionCommit0 (abort on any error)\n");
    for f in &plan.filters {
        let act = if f.action == FWP_ACTION_PERMIT { "PERMIT" } else { "BLOCK" };
        let mut flag_names = Vec::new();
        if (f.flags & FWPM_FILTER_FLAG_BOOTTIME) != 0 {
            flag_names.push("BOOTTIME");
        }
        if (f.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0 {
            flag_names.push("PERSISTENT");
        }
        let cond = match f.condition {
            WfpConditionSpec::None => "ANY".to_string(),
            WfpConditionSpec::LoopbackV4 => "127.0.0.0/8".to_string(),
            WfpConditionSpec::LoopbackV6 => "::1/128".to_string(),
            WfpConditionSpec::RemotePort(p) => format!("remote_port={}", p),
        };
        out.push_str(&format!(
            "  - {} | {} | weight={} | flags={} | cond={} | key={}\n",
            act,
            f.layer_name,
            f.weight,
            flag_names.join("+"),
            cond,
            f.key.format_braced()
        ));
    }
    out.push_str("  Rollback / Atomic Recovery:\n");
    for s in &rec.steps {
        out.push_str(&format!("    {}. {}: {}\n", s.order, s.action, s.description));
    }
    out
}

pub fn format_recovery_dry_run_plan() -> String {
    let rec = build_recovery_plan();
    let mut out = String::new();
    out.push_str(&format!(
        "WFP Atomic Recovery Plan (provider={}, sublayer={}):\n",
        rec.provider_guid.format_braced(),
        rec.sublayer_guid.format_braced()
    ));
    for s in &rec.steps {
        out.push_str(&format!("  {}. {}: {}\n", s.order, s.action, s.description));
    }
    out.push_str("  Plus: remove Beacon netsh/nft/pf firewall rules + remove Beacon hosts-file block\n");
    out
}

// ---------------------------------------------------------------------------
// Windows Runtime Dynamic Loader (fwpuclnt.dll via LoadLibraryA/GetProcAddress)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod win_wfp {
    use super::*;
    use std::ptr;

    const RPC_C_AUTHN_WINNT: u32 = 10;
    const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
    const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
    const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
    const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(name: *const u8) -> isize;
        fn FreeLibrary(hmod: isize) -> i32;
        fn GetProcAddress(hmod: isize, proc_name: *const u8) -> *const c_void;
    }

    type FnEngineOpen0 = unsafe extern "system" fn(
        *const u16, u32, *mut c_void, *const FwpmSession0, *mut *mut c_void,
    ) -> u32;
    type FnEngineClose0 = unsafe extern "system" fn(*mut c_void) -> u32;
    type FnTxnBegin0 = unsafe extern "system" fn(*mut c_void, u32) -> u32;
    type FnTxnCommit0 = unsafe extern "system" fn(*mut c_void) -> u32;
    type FnTxnAbort0 = unsafe extern "system" fn(*mut c_void) -> u32;
    type FnProviderAdd0 = unsafe extern "system" fn(*mut c_void, *const FwpmProvider0, *mut c_void) -> u32;
    type FnProviderDeleteByKey0 = unsafe extern "system" fn(*mut c_void, *const Guid) -> u32;
    type FnSubLayerAdd0 = unsafe extern "system" fn(*mut c_void, *const FwpmSublayer0, *mut c_void) -> u32;
    type FnSubLayerDeleteByKey0 = unsafe extern "system" fn(*mut c_void, *const Guid) -> u32;
    type FnFilterAdd0 = unsafe extern "system" fn(*mut c_void, *const FwpmFilter0, *mut c_void, *mut u64) -> u32;
    type FnFilterDeleteByKey0 = unsafe extern "system" fn(*mut c_void, *const Guid) -> u32;
    type FnFilterDeleteById0 = unsafe extern "system" fn(*mut c_void, u64) -> u32;
    type FnFilterCreateEnumHandle0 = unsafe extern "system" fn(
        *mut c_void, *const FwpmFilterEnumTemplate0, *mut *mut c_void,
    ) -> u32;
    type FnFilterEnum0 = unsafe extern "system" fn(
        *mut c_void, *mut c_void, u32, *mut *mut *mut FwpmFilter0, *mut u32,
    ) -> u32;
    type FnFilterDestroyEnumHandle0 = unsafe extern "system" fn(*mut c_void, *mut c_void) -> u32;
    type FnFreeMemory0 = unsafe extern "system" fn(*mut *mut c_void);

    struct WfpApi {
        hmod: isize,
        engine_open: FnEngineOpen0,
        engine_close: FnEngineClose0,
        txn_begin: FnTxnBegin0,
        txn_commit: FnTxnCommit0,
        txn_abort: FnTxnAbort0,
        provider_add: FnProviderAdd0,
        provider_delete: FnProviderDeleteByKey0,
        sublayer_add: FnSubLayerAdd0,
        sublayer_delete: FnSubLayerDeleteByKey0,
        filter_add: FnFilterAdd0,
        filter_delete_key: FnFilterDeleteByKey0,
        filter_delete_id: FnFilterDeleteById0,
        filter_enum_create: FnFilterCreateEnumHandle0,
        filter_enum: FnFilterEnum0,
        filter_enum_destroy: FnFilterDestroyEnumHandle0,
        free_memory: FnFreeMemory0,
    }

    impl Drop for WfpApi {
        fn drop(&mut self) {
            if self.hmod != 0 {
                unsafe {
                    let _ = FreeLibrary(self.hmod);
                }
            }
        }
    }

    unsafe fn resolve<T>(hmod: isize, sym: &'static [u8]) -> Result<T, String> {
        let p = GetProcAddress(hmod, sym.as_ptr());
        if p.is_null() {
            return Err(format!(
                "fwpuclnt.dll missing export {}",
                String::from_utf8_lossy(sym)
            ));
        }
        Ok(std::mem::transmute_copy(&p))
    }

    impl WfpApi {
        fn load() -> Result<Self, String> {
            unsafe {
                let hmod = LoadLibraryA(b"fwpuclnt.dll\0".as_ptr());
                if hmod == 0 {
                    return Err("LoadLibraryA(fwpuclnt.dll) failed".to_string());
                }
                Ok(Self {
                    hmod,
                    engine_open: resolve(hmod, b"FwpmEngineOpen0\0")?,
                    engine_close: resolve(hmod, b"FwpmEngineClose0\0")?,
                    txn_begin: resolve(hmod, b"FwpmTransactionBegin0\0")?,
                    txn_commit: resolve(hmod, b"FwpmTransactionCommit0\0")?,
                    txn_abort: resolve(hmod, b"FwpmTransactionAbort0\0")?,
                    provider_add: resolve(hmod, b"FwpmProviderAdd0\0")?,
                    provider_delete: resolve(hmod, b"FwpmProviderDeleteByKey0\0")?,
                    sublayer_add: resolve(hmod, b"FwpmSubLayerAdd0\0")?,
                    sublayer_delete: resolve(hmod, b"FwpmSubLayerDeleteByKey0\0")?,
                    filter_add: resolve(hmod, b"FwpmFilterAdd0\0")?,
                    filter_delete_key: resolve(hmod, b"FwpmFilterDeleteByKey0\0")?,
                    filter_delete_id: resolve(hmod, b"FwpmFilterDeleteById0\0")?,
                    filter_enum_create: resolve(hmod, b"FwpmFilterCreateEnumHandle0\0")?,
                    filter_enum: resolve(hmod, b"FwpmFilterEnum0\0")?,
                    filter_enum_destroy: resolve(hmod, b"FwpmFilterDestroyEnumHandle0\0")?,
                    free_memory: resolve(hmod, b"FwpmFreeMemory0\0")?,
                })
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn apply(mode: KillMode) -> Result<WfpApplyReport, String> {
        let api = WfpApi::load()?;
        let plan = build_wfp_plan(mode);
        let mut engine: *mut c_void = ptr::null_mut();

        unsafe {
            let mut session: FwpmSession0 = std::mem::zeroed();
            let mut s_name = to_wide("Beacon Firewall Kill Switch Session");
            session.display_data.name = s_name.as_mut_ptr();
            let rc = (api.engine_open)(ptr::null(), RPC_C_AUTHN_WINNT, ptr::null_mut(), &session, &mut engine);
            if rc != 0 {
                return Err(format!("FwpmEngineOpen0 failed (0x{:08X}); requires Administrator privileges", rc));
            }

            let rc = (api.txn_begin)(engine, 0);
            if rc != 0 {
                let _ = (api.engine_close)(engine);
                return Err(format!("FwpmTransactionBegin0 failed (0x{:08X})", rc));
            }

            let res = (|| -> Result<usize, String> {
                // 1. Register persistent Beacon Firewall provider
                let mut prov_name = to_wide("Beacon Firewall");
                let mut prov_desc = to_wide("Beacon Firewall AI Kill Switch WFP Provider");
                let mut prov: FwpmProvider0 = std::mem::zeroed();
                prov.provider_key = plan.provider_guid;
                prov.display_data.name = prov_name.as_mut_ptr();
                prov.display_data.description = prov_desc.as_mut_ptr();
                prov.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
                let rc = (api.provider_add)(engine, &prov, ptr::null_mut());
                if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
                    return Err(format!("FwpmProviderAdd0 failed (0x{:08X})", rc));
                }

                // 2. Register persistent high-weight Beacon Firewall sublayer
                let mut sub_name = to_wide("Beacon Firewall Kill Switch Sublayer");
                let mut sub_desc = to_wide("High-priority Beacon Firewall air-gap & AI kill switch sublayer");
                let mut prov_key = plan.provider_guid;
                let mut sub: FwpmSublayer0 = std::mem::zeroed();
                sub.sub_layer_key = plan.sublayer_guid;
                sub.display_data.name = sub_name.as_mut_ptr();
                sub.display_data.description = sub_desc.as_mut_ptr();
                sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
                sub.provider_key = &mut prov_key;
                sub.weight = plan.sublayer_weight;
                let rc = (api.sublayer_add)(engine, &sub, ptr::null_mut());
                if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
                    return Err(format!("FwpmSubLayerAdd0 failed (0x{:08X})", rc));
                }

                // 3. Install deterministic filters inside the single transaction
                let mut installed = 0usize;
                for spec in &plan.filters {
                    let mut f_name = to_wide(&spec.name);
                    let mut f_desc = to_wide("Beacon Firewall Kill Switch Filter");
                    let mut filter: FwpmFilter0 = std::mem::zeroed();
                    filter.filter_key = spec.key;
                    filter.display_data.name = f_name.as_mut_ptr();
                    filter.display_data.description = f_desc.as_mut_ptr();
                    filter.flags = spec.flags;
                    filter.provider_key = &mut prov_key;
                    filter.layer_key = spec.layer_key;
                    filter.sub_layer_key = plan.sublayer_guid;
                    filter.weight = FwpValue0 {
                        value_type: FWP_UINT8,
                        value: FwpValueUnion { uint8: spec.weight },
                    };
                    filter.action = FwpmAction0 {
                        action_type: spec.action,
                        filter_type_or_callout: Guid::zero(),
                    };

                    let mut v4_loopback = FwpV4AddrAndMask { addr: 0x7F00_0000, mask: 0xFF00_0000 };
                    let mut v6_loopback = FwpV6AddrAndMask {
                        addr: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                        prefix_length: 128,
                    };
                    let mut cond: FwpmFilterCondition0 = std::mem::zeroed();
                    match spec.condition {
                        WfpConditionSpec::None => {
                            filter.num_filter_conditions = 0;
                            filter.filter_condition = ptr::null_mut();
                        }
                        WfpConditionSpec::LoopbackV4 => {
                            cond.field_key = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                            cond.match_type = FWP_MATCH_EQUAL;
                            cond.condition_value = FwpValue0 {
                                value_type: FWP_V4_ADDR_MASK,
                                value: FwpValueUnion { v4_addr_mask: &mut v4_loopback },
                            };
                            filter.num_filter_conditions = 1;
                            filter.filter_condition = &mut cond;
                        }
                        WfpConditionSpec::LoopbackV6 => {
                            cond.field_key = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                            cond.match_type = FWP_MATCH_EQUAL;
                            cond.condition_value = FwpValue0 {
                                value_type: FWP_V6_ADDR_MASK,
                                value: FwpValueUnion { v6_addr_mask: &mut v6_loopback },
                            };
                            filter.num_filter_conditions = 1;
                            filter.filter_condition = &mut cond;
                        }
                        WfpConditionSpec::RemotePort(port) => {
                            cond.field_key = FWPM_CONDITION_IP_REMOTE_PORT;
                            cond.match_type = FWP_MATCH_EQUAL;
                            cond.condition_value = FwpValue0 {
                                value_type: FWP_UINT16,
                                value: FwpValueUnion { uint16: port },
                            };
                            filter.num_filter_conditions = 1;
                            filter.filter_condition = &mut cond;
                        }
                    }

                    // Remove existing key first to make installation idempotent
                    let _ = (api.filter_delete_key)(engine, &spec.key);
                    let mut fid: u64 = 0;
                    let rc = (api.filter_add)(engine, &filter, ptr::null_mut(), &mut fid);
                    if rc != 0 && rc != FWP_E_ALREADY_EXISTS {
                        return Err(format!("FwpmFilterAdd0({}) failed (0x{:08X})", spec.name, rc));
                    }
                    installed += 1;
                }
                Ok(installed)
            })();

            match res {
                Ok(installed) => {
                    let rc = (api.txn_commit)(engine);
                    let _ = (api.engine_close)(engine);
                    if rc != 0 {
                        return Err(format!("FwpmTransactionCommit0 failed (0x{:08X})", rc));
                    }
                    Ok(WfpApplyReport {
                        applied: true,
                        dry_run: false,
                        filters_installed: installed,
                        boot_time_enabled: mode == KillMode::FullLockdown,
                        persistent_enabled: true,
                        detail: format!(
                            "Installed {} WFP filters under provider {}",
                            installed,
                            plan.provider_guid.format_braced()
                        ),
                    })
                }
                Err(e) => {
                    let _ = (api.txn_abort)(engine);
                    let _ = (api.engine_close)(engine);
                    Err(e)
                }
            }
        }
    }

    /// Safe atomic recovery: deletes ONLY filters owned by BEACON_WFP_PROVIDER_GUID,
    /// then deletes BEACON_WFP_SUBLAYER_GUID and BEACON_WFP_PROVIDER_GUID.
    pub fn remove_all() -> Result<WfpRecoveryReport, String> {
        let api = WfpApi::load()?;
        let mut engine: *mut c_void = ptr::null_mut();

        unsafe {
            let mut session: FwpmSession0 = std::mem::zeroed();
            let mut s_name = to_wide("Beacon Firewall Kill Switch Recovery");
            session.display_data.name = s_name.as_mut_ptr();
            let rc = (api.engine_open)(ptr::null(), RPC_C_AUTHN_WINNT, ptr::null_mut(), &session, &mut engine);
            if rc != 0 {
                return Err(format!("FwpmEngineOpen0 failed (0x{:08X}); requires Administrator privileges", rc));
            }

            let rc = (api.txn_begin)(engine, 0);
            if rc != 0 {
                let _ = (api.engine_close)(engine);
                return Err(format!("FwpmTransactionBegin0 failed (0x{:08X})", rc));
            }

            let mut removed = 0usize;
            let mut prov_key = BEACON_WFP_PROVIDER_GUID;

            // 1. Enumerate and delete any filters owned by Beacon's provider GUID across all 4 ALE layers
            let layers = [
                FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            ];
            for layer in layers {
                let mut tmpl: FwpmFilterEnumTemplate0 = std::mem::zeroed();
                tmpl.provider_key = &mut prov_key;
                tmpl.layer_key = layer;
                tmpl.action_mask = 0xFFFF_FFFF;
                let mut enum_handle: *mut c_void = ptr::null_mut();
                if (api.filter_enum_create)(engine, &tmpl, &mut enum_handle) == 0 && !enum_handle.is_null() {
                    let mut entries: *mut *mut FwpmFilter0 = ptr::null_mut();
                    let mut count: u32 = 0;
                    if (api.filter_enum)(engine, enum_handle, 256, &mut entries, &mut count) == 0 && !entries.is_null() {
                        for i in 0..(count as usize) {
                            let fptr = *entries.add(i);
                            if !fptr.is_null() {
                                let fid = (*fptr).filter_id;
                                if (api.filter_delete_id)(engine, fid) == 0 {
                                    removed += 1;
                                }
                            }
                        }
                        let mut raw_ptr = entries as *mut c_void;
                        (api.free_memory)(&mut raw_ptr);
                    }
                    let _ = (api.filter_enum_destroy)(engine, enum_handle);
                }
            }

            // 2. Also explicitly delete all deterministic filter keys (handles boot-time filters reliably)
            for key in all_deterministic_filter_keys() {
                let rc = (api.filter_delete_key)(engine, &key);
                if rc == 0 {
                    removed += 1;
                } else if rc != FWP_E_FILTER_NOT_FOUND {
                    // Continue best-effort cleanup
                }
            }

            // 3. Delete sublayer, then provider
            let sub_rc = (api.sublayer_delete)(engine, &BEACON_WFP_SUBLAYER_GUID);
            let sublayer_removed = sub_rc == 0 || sub_rc == FWP_E_SUBLAYER_NOT_FOUND;

            let prov_rc = (api.provider_delete)(engine, &BEACON_WFP_PROVIDER_GUID);
            let provider_removed = prov_rc == 0 || prov_rc == FWP_E_PROVIDER_NOT_FOUND;

            let commit_rc = (api.txn_commit)(engine);
            let _ = (api.engine_close)(engine);
            if commit_rc != 0 {
                return Err(format!("FwpmTransactionCommit0 recovery failed (0x{:08X})", commit_rc));
            }

            Ok(WfpRecoveryReport {
                dry_run: false,
                filters_removed: removed,
                sublayer_removed,
                provider_removed,
                detail: format!(
                    "Removed {} Beacon WFP filter(s), sublayer={}, provider={}",
                    removed, sublayer_removed, provider_removed
                ),
            })
        }
    }
}

pub fn wfp_apply(mode: KillMode, dry_run: bool) -> Result<WfpApplyReport, String> {
    let plan = build_wfp_plan(mode);
    if dry_run {
        return Ok(WfpApplyReport {
            applied: false,
            dry_run: true,
            filters_installed: plan.filters.len(),
            boot_time_enabled: mode == KillMode::FullLockdown,
            persistent_enabled: true,
            detail: format_dry_run_plan(mode),
        });
    }
    #[cfg(windows)]
    {
        win_wfp::apply(mode)
    }
    #[cfg(not(windows))]
    {
        Err("Windows WFP filters are only available on Windows".to_string())
    }
}

pub fn wfp_remove_all(dry_run: bool) -> Result<WfpRecoveryReport, String> {
    if dry_run {
        return Ok(WfpRecoveryReport {
            dry_run: true,
            filters_removed: 0,
            sublayer_removed: false,
            provider_removed: false,
            detail: format_recovery_dry_run_plan(),
        });
    }
    #[cfg(windows)]
    {
        win_wfp::remove_all()
    }
    #[cfg(not(windows))]
    {
        Ok(WfpRecoveryReport {
            dry_run: false,
            filters_removed: 0,
            sublayer_removed: false,
            provider_removed: false,
            detail: "WFP not applicable on non-Windows OS".to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::mem::{align_of, size_of};

    #[test]
    fn test_wfp_64bit_windows_abi_struct_layouts() {
        // Verified directly against Windows SDK fwpmtypes.h / fwptypes.h on x86_64
        if size_of::<*const c_void>() == 8 {
            assert_eq!((size_of::<Guid>(), align_of::<Guid>()), (16, 4));
            assert_eq!((size_of::<FwpByteBlob>(), align_of::<FwpByteBlob>()), (16, 8));
            assert_eq!((size_of::<FwpmDisplayData0>(), align_of::<FwpmDisplayData0>()), (16, 8));
            assert_eq!((size_of::<FwpmSession0>(), align_of::<FwpmSession0>()), (72, 8));
            assert_eq!((size_of::<FwpmProvider0>(), align_of::<FwpmProvider0>()), (64, 8));
            assert_eq!((size_of::<FwpmSublayer0>(), align_of::<FwpmSublayer0>()), (72, 8));
            assert_eq!((size_of::<FwpV4AddrAndMask>(), align_of::<FwpV4AddrAndMask>()), (8, 4));
            assert_eq!((size_of::<FwpV6AddrAndMask>(), align_of::<FwpV6AddrAndMask>()), (17, 1));
            assert_eq!((size_of::<FwpValue0>(), align_of::<FwpValue0>()), (16, 8));
            assert_eq!((size_of::<FwpConditionValue0>(), align_of::<FwpConditionValue0>()), (16, 8));
            assert_eq!((size_of::<FwpmFilterCondition0>(), align_of::<FwpmFilterCondition0>()), (40, 8));
            assert_eq!((size_of::<FwpmAction0>(), align_of::<FwpmAction0>()), (20, 4));
            assert_eq!((size_of::<FwpmFilter0>(), align_of::<FwpmFilter0>()), (200, 8));
            assert_eq!((size_of::<FwpmFilterEnumTemplate0>(), align_of::<FwpmFilterEnumTemplate0>()), (72, 8));
        }
    }

    #[test]
    fn test_wfp_deterministic_guids_and_uniqueness() {
        assert_eq!(
            BEACON_WFP_PROVIDER_GUID.format_braced(),
            "{b3ac0f01-4b11-4d90-9a10-beac0f000001}"
        );
        assert_eq!(
            BEACON_WFP_SUBLAYER_GUID.format_braced(),
            "{b3ac0f01-4b11-4d90-9a10-beac0f000002}"
        );
        assert_eq!(
            FWPM_LAYER_ALE_AUTH_CONNECT_V4.format_braced(),
            "{c38d57d1-05a7-4c33-904f-7fbceee60e82}"
        );
        assert_eq!(
            FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6.format_braced(),
            "{a3b42c97-9f04-4672-b87e-cee9c483257f}"
        );

        let keys = all_deterministic_filter_keys();
        let mut unique = HashSet::new();
        unique.insert(BEACON_WFP_PROVIDER_GUID.format_braced());
        unique.insert(BEACON_WFP_SUBLAYER_GUID.format_braced());
        for k in &keys {
            assert!(
                unique.insert(k.format_braced()),
                "duplicate WFP GUID detected: {}",
                k.format_braced()
            );
        }
    }

    #[test]
    fn test_wfp_lockdown_plan_precedence_and_flags() {
        let plan = build_wfp_plan(KillMode::FullLockdown);
        assert_eq!(plan.sublayer_weight, 0xFFFF);
        assert_eq!(plan.filters.len(), 8);

        let permits: Vec<&WfpFilterSpec> = plan.filters.iter().filter(|f| f.action == FWP_ACTION_PERMIT).collect();
        let blocks: Vec<&WfpFilterSpec> = plan.filters.iter().filter(|f| f.action == FWP_ACTION_BLOCK).collect();
        assert_eq!(permits.len(), 4);
        assert_eq!(blocks.len(), 4);

        // Every loopback permit MUST strictly outrank every block-all filter
        for p in &permits {
            assert!((p.flags & FWPM_FILTER_FLAG_BOOTTIME) != 0);
            assert!((p.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0);
            for b in &blocks {
                assert!(p.weight > b.weight, "loopback permit weight {} must outrank block {}", p.weight, b.weight);
            }
        }
        for b in &blocks {
            assert!((b.flags & FWPM_FILTER_FLAG_BOOTTIME) != 0);
            assert!((b.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0);
        }

        // Verify AI-Off mode targets AI ports with PERSISTENT flag
        let ai_plan = build_wfp_plan(KillMode::AiOff);
        assert_eq!(ai_plan.filters.len(), AI_LOCAL_PORTS.len() * 2);
        assert!(ai_plan.filters.iter().all(|f| f.action == FWP_ACTION_BLOCK && (f.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0));
    }

    #[test]
    fn test_wfp_atomic_recovery_plan_order_and_scope() {
        let rec = build_recovery_plan();
        assert_eq!(rec.provider_guid, BEACON_WFP_PROVIDER_GUID);
        assert_eq!(rec.sublayer_guid, BEACON_WFP_SUBLAYER_GUID);
        assert_eq!(rec.steps.len(), 5);
        assert_eq!(rec.steps[0].action, "FwpmTransactionBegin0");
        assert!(rec.steps[1].action.contains("FwpmFilterDeleteById0"));
        assert_eq!(rec.steps[2].action, "FwpmSubLayerDeleteByKey0");
        assert_eq!(rec.steps[3].action, "FwpmProviderDeleteByKey0");
        assert_eq!(rec.steps[4].action, "FwpmTransactionCommit0");

        let dry = format_dry_run_plan(KillMode::FullLockdown);
        assert!(dry.contains("BOOTTIME+PERSISTENT"));
        assert!(dry.contains("127.0.0.0/8"));
        assert!(dry.contains("::1/128"));
        assert!(dry.contains("FwpmTransactionBegin0"));

        let rec_dry = format_recovery_dry_run_plan();
        assert!(rec_dry.contains("FwpmSubLayerDeleteByKey0"));
        assert!(rec_dry.contains("FwpmProviderDeleteByKey0"));
    }
}
