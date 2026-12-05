use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=ui/main_window.slint");
    println!("cargo:rerun-if-changed=ui/icons.slint");
    println!("cargo:rerun-if-changed=ui/assets/logo.png");
    println!("cargo:rerun-if-changed=../../bins/playfair.dll");
    println!("cargo:rerun-if-changed=../../bins/zlaac.dll");
    slint_build::compile("ui/main_window.slint").expect("Failed to compile ui/main_window.slint");

    embed_windows_app_icon();
    stage_embedded_vcam_dll();
}

/// Copies the freshly built `iphone_link_vcam.dll` (when present) into `OUT_DIR/embedded_vcam.dll`
/// so `iphone-link.exe` ships as a single self-contained executable with zero sidecar DLLs.
fn stage_embedded_vcam_dll() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let profile = env::var("PROFILE").unwrap_or_else(|_| "debug".to_string());
    let repo_root = manifest_dir.join("..").join("..");
    let candidates = [
        repo_root.join("target").join(&profile).join("iphone_link_vcam.dll"),
        repo_root.join("target").join("release").join("iphone_link_vcam.dll"),
        repo_root.join("target").join("debug").join("iphone_link_vcam.dll"),
    ];
    for c in &candidates {
        println!("cargo:rerun-if-changed={}", c.display());
    }
    let dst = out_dir.join("embedded_vcam.dll");
    if let Some(src) = candidates.into_iter().find(|p| p.is_file()) {
        if let Ok(bytes) = fs::read(&src) {
            write_if_changed(&dst, &bytes);
            return;
        }
    }
    write_if_changed(&dst, &[]);
}

/// Emits a native x86_64 PE/COFF `.rsrc` object embedding `assets/iphone_link.ico` as
/// `RT_GROUP_ICON` ID 1 (plus `RT_ICON` IDs `1..=N`) with zero external toolchain tools.
fn embed_windows_app_icon() {
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    if target_os != "windows" || target_arch != "x86_64" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let ico_path = manifest_dir.join("..").join("..").join("assets").join("iphone_link.ico");
    println!("cargo:rerun-if-changed={}", ico_path.display());

    let ico_bytes = fs::read(&ico_path)
        .unwrap_or_else(|e| panic!("Failed to read app icon {}: {e}", ico_path.display()));
    let coff_bytes = build_icon_rsrc_coff_amd64(&ico_bytes)
        .expect("Failed to compile iphone_link.ico into PE/COFF .rsrc object");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let obj_path = out_dir.join("app_icon_rsrc.o");
    write_if_changed(&obj_path, &coff_bytes);
    println!("cargo:rustc-link-arg-bin=iphone-link={}", obj_path.display());
}

fn write_if_changed(path: &Path, bytes: &[u8]) {
    if fs::read(path).ok().as_deref() == Some(bytes) {
        return;
    }
    fs::write(path, bytes).unwrap_or_else(|e| panic!("Failed to write {}: {e}", path.display()));
}

struct IconEntry<'a> {
    width: u8,
    height: u8,
    color_count: u8,
    reserved: u8,
    planes: u16,
    bit_count: u16,
    data: &'a [u8],
}

fn parse_ico(ico: &[u8]) -> Result<Vec<IconEntry<'_>>, String> {
    if ico.len() < 6 {
        return Err("ICO file truncated (< 6 bytes)".into());
    }
    let reserved = u16::from_le_bytes([ico[0], ico[1]]);
    let kind = u16::from_le_bytes([ico[2], ico[3]]);
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    if reserved != 0 || kind != 1 || count == 0 {
        return Err(format!("Invalid ICO header: reserved={reserved} kind={kind} count={count}"));
    }
    let dir_end = 6usize
        .checked_add(count * 16)
        .ok_or_else(|| "ICO entry count overflow".to_string())?;
    if ico.len() < dir_end {
        return Err("ICO directory truncated".into());
    }

    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = 6 + i * 16;
        let width = ico[base];
        let height = ico[base + 1];
        let color_count = ico[base + 2];
        let reserved_e = ico[base + 3];
        let planes = u16::from_le_bytes([ico[base + 4], ico[base + 5]]);
        let bit_count = u16::from_le_bytes([ico[base + 6], ico[base + 7]]);
        let size = u32::from_le_bytes([ico[base + 8], ico[base + 9], ico[base + 10], ico[base + 11]]) as usize;
        let offset = u32::from_le_bytes([ico[base + 12], ico[base + 13], ico[base + 14], ico[base + 15]]) as usize;
        let end = offset.checked_add(size).ok_or_else(|| "ICO payload offset overflow".to_string())?;
        if size == 0 || end > ico.len() {
            return Err(format!("ICO entry {i} out of bounds (off={offset}, size={size})"));
        }
        entries.push(IconEntry {
            width,
            height,
            color_count,
            reserved: reserved_e,
            planes: if planes == 0 { 1 } else { planes },
            bit_count: if bit_count == 0 { 32 } else { bit_count },
            data: &ico[offset..end],
        });
    }
    Ok(entries)
}

fn push_dir_header(buf: &mut Vec<u8>, id_entry_count: u16) {
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    buf.extend_from_slice(&0u16.to_le_bytes()); // MajorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // MinorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    buf.extend_from_slice(&id_entry_count.to_le_bytes()); // NumberOfIdEntries
}

fn push_dir_entry(buf: &mut Vec<u8>, id: u32, offset_or_subdir: u32) {
    buf.extend_from_slice(&id.to_le_bytes());
    buf.extend_from_slice(&offset_or_subdir.to_le_bytes());
}

fn align4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn build_icon_rsrc_coff_amd64(ico: &[u8]) -> Result<Vec<u8>, String> {
    const RT_ICON: u32 = 3;
    const RT_GROUP_ICON: u32 = 14;
    const LANG_EN_US: u32 = 0x0409;
    const SUBDIR_FLAG: u32 = 0x8000_0000;

    let entries = parse_ico(ico)?;
    let n = entries.len();

    // Build GRPICONDIR payload for RT_GROUP_ICON ID 1
    let mut grp_payload = Vec::with_capacity(6 + n * 14);
    grp_payload.extend_from_slice(&0u16.to_le_bytes());
    grp_payload.extend_from_slice(&1u16.to_le_bytes());
    grp_payload.extend_from_slice(&(n as u16).to_le_bytes());
    for (idx, e) in entries.iter().enumerate() {
        grp_payload.push(e.width);
        grp_payload.push(e.height);
        grp_payload.push(e.color_count);
        grp_payload.push(e.reserved);
        grp_payload.extend_from_slice(&e.planes.to_le_bytes());
        grp_payload.extend_from_slice(&e.bit_count.to_le_bytes());
        grp_payload.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
        grp_payload.extend_from_slice(&((idx + 1) as u16).to_le_bytes());
    }

    // Precompute deterministic layout offsets inside `.rsrc`
    // Level 1: Root (2 type entries: RT_ICON=3, RT_GROUP_ICON=14)
    let off_root = 0u32;
    let size_root = 16 + 2 * 8;

    // Level 2a: RT_ICON (N id entries: 1..=N)
    let off_l2_icon = off_root + size_root;
    let size_l2_icon = 16 + (n as u32) * 8;

    // Level 2b: RT_GROUP_ICON (1 id entry: 1)
    let off_l2_group = off_l2_icon + size_l2_icon;
    let size_l2_group = 16 + 8;

    // Level 3: (N + 1) language directories, each 16 + 8 = 24 bytes
    let off_l3_base = off_l2_group + size_l2_group;
    let leaf_count = n + 1;
    let size_l3_all = (leaf_count as u32) * 24;

    // Data entries: (N + 1) x 16 bytes
    let off_data_entries = off_l3_base + size_l3_all;
    let size_data_entries = (leaf_count as u32) * 16;

    // Payload start (4-byte aligned)
    let mut off_payload_cur = off_data_entries + size_data_entries;
    let mut payload_offsets = Vec::with_capacity(leaf_count);
    let mut payload_sizes = Vec::with_capacity(leaf_count);
    for e in &entries {
        payload_offsets.push(off_payload_cur);
        payload_sizes.push(e.data.len() as u32);
        off_payload_cur += ((e.data.len() as u32) + 3) & !3;
    }
    payload_offsets.push(off_payload_cur);
    payload_sizes.push(grp_payload.len() as u32);
    let total_rsrc_size = (off_payload_cur + (((grp_payload.len() as u32) + 3) & !3)) as usize;

    let mut rsrc = Vec::with_capacity(total_rsrc_size);

    // Emit Level 1 (Root)
    push_dir_header(&mut rsrc, 2);
    push_dir_entry(&mut rsrc, RT_ICON, off_l2_icon | SUBDIR_FLAG);
    push_dir_entry(&mut rsrc, RT_GROUP_ICON, off_l2_group | SUBDIR_FLAG);

    // Emit Level 2a (RT_ICON)
    push_dir_header(&mut rsrc, n as u16);
    for i in 0..n {
        let l3_off = off_l3_base + (i as u32) * 24;
        push_dir_entry(&mut rsrc, (i + 1) as u32, l3_off | SUBDIR_FLAG);
    }

    // Emit Level 2b (RT_GROUP_ICON)
    push_dir_header(&mut rsrc, 1);
    let l3_group_off = off_l3_base + (n as u32) * 24;
    push_dir_entry(&mut rsrc, 1, l3_group_off | SUBDIR_FLAG);

    // Emit Level 3 (Language dirs)
    for i in 0..leaf_count {
        let de_off = off_data_entries + (i as u32) * 16;
        push_dir_header(&mut rsrc, 1);
        push_dir_entry(&mut rsrc, LANG_EN_US, de_off);
    }

    // Emit IMAGE_RESOURCE_DATA_ENTRY records + record relocation offsets
    let mut reloc_vaddrs = Vec::with_capacity(leaf_count);
    for i in 0..leaf_count {
        reloc_vaddrs.push(rsrc.len() as u32);
        rsrc.extend_from_slice(&payload_offsets[i].to_le_bytes()); // OffsetToData (relocated via ADDR32NB)
        rsrc.extend_from_slice(&payload_sizes[i].to_le_bytes()); // Size
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // CodePage
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    }

    // Emit payloads
    for e in &entries {
        rsrc.extend_from_slice(e.data);
        align4(&mut rsrc);
    }
    rsrc.extend_from_slice(&grp_payload);
    align4(&mut rsrc);

    // Assemble x86_64 COFF object
    const FILE_HEADER_SIZE: u32 = 20;
    const SECTION_HEADER_SIZE: u32 = 40;
    const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
    const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
    const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
    const IMAGE_REL_AMD64_ADDR32NB: u16 = 3;
    const IMAGE_SYM_CLASS_STATIC: u8 = 3;

    let ptr_raw_data = FILE_HEADER_SIZE + SECTION_HEADER_SIZE;
    let ptr_relocs = ptr_raw_data + (rsrc.len() as u32);
    let reloc_bytes_len = (reloc_vaddrs.len() as u32) * 10;
    let ptr_symtab = ptr_relocs + reloc_bytes_len;

    let mut coff = Vec::with_capacity(ptr_symtab as usize + 18 + 4);

    // COFF File Header (20 bytes)
    coff.extend_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    coff.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    coff.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    coff.extend_from_slice(&ptr_symtab.to_le_bytes()); // PointerToSymbolTable
    coff.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols
    coff.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    coff.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // Section Header: .rsrc (40 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0");
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    coff.extend_from_slice(&(rsrc.len() as u32).to_le_bytes()); // SizeOfRawData
    coff.extend_from_slice(&ptr_raw_data.to_le_bytes()); // PointerToRawData
    coff.extend_from_slice(&ptr_relocs.to_le_bytes()); // PointerToRelocations
    coff.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    coff.extend_from_slice(&(reloc_vaddrs.len() as u16).to_le_bytes()); // NumberOfRelocations
    coff.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    coff.extend_from_slice(&(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ).to_le_bytes());

    // Section Raw Data
    coff.extend_from_slice(&rsrc);

    // Relocations (10 bytes each)
    for vaddr in reloc_vaddrs {
        coff.extend_from_slice(&vaddr.to_le_bytes());
        coff.extend_from_slice(&0u32.to_le_bytes()); // SymbolTableIndex 0 = .rsrc
        coff.extend_from_slice(&IMAGE_REL_AMD64_ADDR32NB.to_le_bytes());
    }

    // Symbol Table: 1 symbol for `.rsrc` (18 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0");
    coff.extend_from_slice(&0u32.to_le_bytes()); // Value
    coff.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber (1-based)
    coff.extend_from_slice(&0u16.to_le_bytes()); // Type
    coff.push(IMAGE_SYM_CLASS_STATIC); // StorageClass
    coff.push(0); // NumberOfAuxSymbols

    // String Table (4 bytes: empty)
    coff.extend_from_slice(&4u32.to_le_bytes());

    Ok(coff)
}
