use std::ffi::c_void;

#[repr(C)]
struct ImageDosHeader {
    e_magic: u16, e_cblp: u16, e_cp: u16, e_crlc: u16, e_cparhdr: u16,
    e_minalloc: u16, e_maxalloc: u16, e_ss: u16, e_sp: u16, e_csum: u16,
    e_ip: u16, e_cs: u16, e_lfarlc: u16, e_ovno: u16, e_res: [u16; 4],
    e_oemid: u16, e_oeminfo: u16, e_res2: [u16; 10], e_lfanew: i32,
}

#[repr(C)]
struct ImageFileHeader {
    machine: u16, number_of_sections: u16, time_date_stamp: u32,
    pointer_to_symbol_table: u32, number_of_symbols: u32,
    size_of_optional_header: u16, characteristics: u16,
}

#[repr(C)]
struct ImageOptionalHeader64 {
    magic: u16, major_linker_version: u8, minor_linker_version: u8,
    size_of_code: u32, size_of_initialized_data: u32, size_of_uninitialized_data: u32,
    address_of_entry_point: u32, base_of_code: u32, image_base: u64,
    section_alignment: u32, file_alignment: u32,
    // ... (on s'arrête là pour ce PoC)
}

#[repr(C)]
struct ImageNtHeaders64 {
    signature: u32, file_header: ImageFileHeader, optional_header: ImageOptionalHeader64,
}

#[repr(C)]
struct ImageSectionHeader {
    name: [u8; 8], virtual_size: u32, virtual_address: u32, size_of_raw_data: u32,
    pointer_to_raw_data: u32, pointer_to_relocations: u32, pointer_to_linenumbers: u32,
    number_of_relocations: u16, number_of_linenumbers: u16, characteristics: u32,
}

pub unsafe fn find_text_section(module_base: *mut c_void) -> Result<(*mut u8, usize), String> {
    let base = module_base as *mut u8;
    let dos_header = base as *mut ImageDosHeader;

    if (*dos_header).e_magic != 0x5A4D {
        return Err(format!("Invalid DOS header magic: {:#x}", (*dos_header).e_magic));
    }

    let nt_headers = base.add((*dos_header).e_lfanew as usize) as *mut ImageNtHeaders64;
    if (*nt_headers).signature != 0x00004550 {
        return Err(format!("Invalid NT headers signature: {:#x}", (*nt_headers).signature));
    }

    let number_of_sections = (*nt_headers).file_header.number_of_sections as usize;
    let size_of_optional_header = (*nt_headers).file_header.size_of_optional_header as usize;

    let section_headers = base
        .add((*dos_header).e_lfanew as usize)
        .add(std::mem::size_of::<u32>() + std::mem::size_of::<ImageFileHeader>())
        .add(size_of_optional_header) as *mut ImageSectionHeader;

    for i in 0..number_of_sections {
        let section = section_headers.add(i);
        let name = &(*section).name;
        
        // On vérifie les 5 premiers octets pour matcher ".text"
        if &name[0..5] == b".text" {
            let addr = base.add((*section).virtual_address as usize);
            let size = (*section).virtual_size as usize;
            return Ok((addr, size));
        }
    }
    Err("Could not find .text section in the module".into())
}