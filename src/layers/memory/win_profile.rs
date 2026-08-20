#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct WinProfile {
    pub name: &'static str,
    pub build_number: u32,
    pub eprocess_size: usize,
    pub eprocess_unique_process_id: usize,
    pub eprocess_image_file_name: usize,
    pub eprocess_vad_root: usize,
    pub eprocess_active_process_links: usize,
    pub eprocess_peb: usize,
    pub mmvad_short_size: usize,
    pub mmvad_short_starting_vpn: usize,
    pub mmvad_short_ending_vpn: usize,
    pub mmvad_short_u: usize,
    pub mmvad_short_left_child: usize,
    pub mmvad_short_right_child: usize,
    pub mmvad_short_parent: usize,
    pub rtl_balanced_node_left: usize,
    pub rtl_balanced_node_right: usize,
    pub is_rtl_avl_tree: bool,
}

impl WinProfile {
    pub fn all_profiles() -> Vec<WinProfile> {
        vec![
            WinProfile {
                name: "Win7SP1x64", build_number: 7601,
                eprocess_size: 0x4E0, eprocess_unique_process_id: 0x180,
                eprocess_image_file_name: 0x2E0, eprocess_vad_root: 0x448,
                eprocess_active_process_links: 0x188, eprocess_peb: 0x338,
                mmvad_short_size: 0x40, mmvad_short_starting_vpn: 0x10,
                mmvad_short_ending_vpn: 0x18, mmvad_short_u: 0x20,
                mmvad_short_left_child: 0x00, mmvad_short_right_child: 0x08,
                mmvad_short_parent: 0x10, rtl_balanced_node_left: 0x00, rtl_balanced_node_right: 0x08,
                is_rtl_avl_tree: false,
            },
            WinProfile {
                name: "Win10_1903x64", build_number: 18362,
                eprocess_size: 0xA40, eprocess_unique_process_id: 0x440,
                eprocess_image_file_name: 0x450, eprocess_vad_root: 0x608,
                eprocess_active_process_links: 0x448, eprocess_peb: 0x550,
                mmvad_short_size: 0x40, mmvad_short_starting_vpn: 0x18,
                mmvad_short_ending_vpn: 0x20, mmvad_short_u: 0x28,
                mmvad_short_left_child: 0x00, mmvad_short_right_child: 0x08,
                mmvad_short_parent: 0x10, rtl_balanced_node_left: 0x00, rtl_balanced_node_right: 0x08,
                is_rtl_avl_tree: true,
            },
            WinProfile {
                name: "Win10_2004x64", build_number: 19041,
                eprocess_size: 0xA48, eprocess_unique_process_id: 0x440,
                eprocess_image_file_name: 0x450, eprocess_vad_root: 0x608,
                eprocess_active_process_links: 0x448, eprocess_peb: 0x550,
                mmvad_short_size: 0x40, mmvad_short_starting_vpn: 0x18,
                mmvad_short_ending_vpn: 0x20, mmvad_short_u: 0x28,
                mmvad_short_left_child: 0x00, mmvad_short_right_child: 0x08,
                mmvad_short_parent: 0x10, rtl_balanced_node_left: 0x00, rtl_balanced_node_right: 0x08,
                is_rtl_avl_tree: true,
            },
            WinProfile {
                name: "Win11_21H2x64", build_number: 22000,
                eprocess_size: 0xB48, eprocess_unique_process_id: 0x440,
                eprocess_image_file_name: 0x450, eprocess_vad_root: 0x7C8,
                eprocess_active_process_links: 0x448, eprocess_peb: 0x550,
                mmvad_short_size: 0x40, mmvad_short_starting_vpn: 0x18,
                mmvad_short_ending_vpn: 0x20, mmvad_short_u: 0x28,
                mmvad_short_left_child: 0x00, mmvad_short_right_child: 0x08,
                mmvad_short_parent: 0x10, rtl_balanced_node_left: 0x00, rtl_balanced_node_right: 0x08,
                is_rtl_avl_tree: true,
            },
            WinProfile {
                name: "Win7SP1x86PAE", build_number: 7601,
                eprocess_size: 0x2C0, eprocess_unique_process_id: 0xB4,
                eprocess_image_file_name: 0x16C, eprocess_vad_root: 0x278,
                eprocess_active_process_links: 0xB8, eprocess_peb: 0x1A8,
                mmvad_short_size: 0x28, mmvad_short_starting_vpn: 0x0C,
                mmvad_short_ending_vpn: 0x10, mmvad_short_u: 0x14,
                mmvad_short_left_child: 0x00, mmvad_short_right_child: 0x04,
                mmvad_short_parent: 0x08, rtl_balanced_node_left: 0x00, rtl_balanced_node_right: 0x04,
                is_rtl_avl_tree: false,
            },
        ]
    }
}
