use std::fs;
use std::io;

fn main() -> io::Result<()> {
    let bin = fs::read("rdir")?;
    let header = get_elf_header(&bin);
    if !header.is_elf() {
        eprintln!("binary is not valid elf");
        std::process::exit(1);
    }
    let s_headers = header.get_section_headers(&bin);
    for (i, header) in s_headers.iter().enumerate() {
        println!("[ {} ]: {:#?}", i, header);
    }
    Ok(())
}
///Contains fields found in range 1..64 bytes of selected binary file
#[derive(Debug)]
struct ElfHeader {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

///Fields found in each section header
///Contains important fields such as sh_name pointing to
///section header names found in sh_str_tab 
#[derive(Debug)]
struct SectionHeader {
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}


///Methods to verify valid elf, find & find section offsets
///Required in order to navigate and find valid offsets across binaries
///Find offset of section header for elf file
///Check and exit process if not valid elf

impl ElfHeader {
    fn is_elf(&self) -> bool {
        &self.e_ident[0..4] == b"\x7fELF"
    }
    fn find_shstrtab(&self, bin: &[u8]) {
        let start = self.e_shoff + (64 * 33);
        let end = start + 64;
        let sh_str_tab = &bin[start as usize..end as usize];
        for byte in sh_str_tab {
            print!("{:02x} ", byte);
        }
        println!();
    }
    fn get_section_headers(&self, bin: &[u8]) -> Vec<SectionHeader> {
        let mut section_start = self.e_shoff;
        let mut headers: Vec<SectionHeader> = Vec::with_capacity(self.e_shnum as usize);
        for _ in 0..self.e_shnum as usize {
            let s = section_start as usize;
            headers.push(SectionHeader {
                    sh_name:      u32::from_le_bytes(bin[s..s + 4].try_into().unwrap()),
                    sh_type:      u32::from_le_bytes(bin[s + 4..s + 8].try_into().unwrap()),
                    sh_flags:     u64::from_le_bytes(bin[s + 8..s + 16].try_into().unwrap()),
                    sh_addr:      u64::from_le_bytes(bin[s + 16..s + 24].try_into().unwrap()),
                    sh_offset:    u64::from_le_bytes(bin[s + 24..s + 32].try_into().unwrap()),
                    sh_size:      u64::from_le_bytes(bin[s + 32..s + 40].try_into().unwrap()),
                    sh_link:      u32::from_le_bytes(bin[s + 40..s + 44].try_into().unwrap()),
                    sh_info:      u32::from_le_bytes(bin[s + 44..s + 48].try_into().unwrap()),
                    sh_addralign: u64::from_le_bytes(bin[s + 48..s + 56].try_into().unwrap()),
                    sh_entsize:   u64::from_le_bytes(bin[s + 56..s + 64].try_into().unwrap()),
            });   

            section_start += 64;
        }
        headers
    }
}


///Gets all valid fields from the first 64 bytes of the file containing the elf header
///Return result wrapped as ElfHeader struct for binary navigation and validation
fn get_elf_header(bin: &[u8]) -> ElfHeader {
    ElfHeader {
    e_ident:     bin[0..16].try_into().unwrap(),
    e_type:      u16::from_le_bytes(bin[16..18].try_into().unwrap()),
    e_machine:   u16::from_le_bytes(bin[18..20].try_into().unwrap()),
    e_version:   u32::from_le_bytes(bin[20..24].try_into().unwrap()),
    e_entry:     u64::from_le_bytes(bin[24..32].try_into().unwrap()),
    e_phoff:     u64::from_le_bytes(bin[32..40].try_into().unwrap()),
    e_shoff:     u64::from_le_bytes(bin[40..48].try_into().unwrap()),
    e_flags:     u32::from_le_bytes(bin[48..52].try_into().unwrap()),
    e_ehsize:    u16::from_le_bytes(bin[52..54].try_into().unwrap()),
    e_phentsize: u16::from_le_bytes(bin[54..56].try_into().unwrap()),
    e_phnum:     u16::from_le_bytes(bin[56..58].try_into().unwrap()),
    e_shentsize: u16::from_le_bytes(bin[58..60].try_into().unwrap()),
    e_shnum:     u16::from_le_bytes(bin[60..62].try_into().unwrap()),
    e_shstrndx:  u16::from_le_bytes(bin[62..64].try_into().unwrap()),
    }
}






