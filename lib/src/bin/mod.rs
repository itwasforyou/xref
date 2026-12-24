mod elf;
mod macho;
mod pe;

use crate::util::types::{Export, Import, Reloc, Section};

#[derive(Clone, Debug, Default)]
pub struct Symbol {
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub kind: String,
    pub source: String,
}

#[derive(Clone, Debug, Default)]
pub struct Parsed {
    pub format: String,
    pub arch: String,
    pub bits: u8,
    pub endian: String,
    pub entry: u64,
    pub imageBase: u64,
    pub subsystem: String,
    pub compiler: String,
    pub debugInfo: String,
    pub protections: Vec<String>,
    pub libraries: Vec<String>,
    pub sections: Vec<Section>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub symbols: Vec<Symbol>,
    pub functionStarts: Vec<u64>,
    pub pdata: Vec<(u64, u64)>,
    pub ehFrame: Vec<(u64, u64)>,
    pub relocations: Vec<Reloc>,
    pub warnings: Vec<String>,
}

pub fn parse(data: &[u8]) -> Result<Parsed, String> {
    if data.is_empty() {
        return Err("The file is empty.".into());
    }

    if data.len() >= 2 && &data[0..2] == b"MZ" {
        match pe::parse(data) {
            Ok(parsed) => return Ok(parsed),
            Err(err) => {
                let mut raw = parseRaw(data);
                raw.warnings.push(format!("PE parse failed: {} Treated as raw binary.", err));
                return Ok(raw);
            }
        }
    }

    if data.len() >= 4 && &data[0..4] == b"\x7fELF" {
        return elf::parse(data);
    }

    if macho::isMacho(data) {
        return macho::parse(data);
    }

    Ok(parseRaw(data))
}

fn parseRaw(data: &[u8]) -> Parsed {
    let mut parsed = Parsed {
        format: "Raw".into(),
        arch: detectRawArch(data).into(),
        bits: 64,
        endian: "little".into(),
        subsystem: "Raw binary".into(),
        compiler: "Unknown".into(),
        debugInfo: "None".into(),
        ..Default::default()
    };

    if parsed.arch == "x86" {
        parsed.bits = 32;
    }

    parsed.sections.push(Section {
        name: "Raw".into(),
        kind: "data".into(),
        address: 0,
        size: data.len() as u64,
        offset: 0,
        rawSize: data.len() as u64,
        readable: true,
        writable: false,
        executable: true,
        entropy: crate::util::hash::entropy(data),
    });

    parsed
}

fn detectRawArch(data: &[u8]) -> &'static str {
    let mut x64 = 0;
    let mut x86 = 0;
    let mut arm64 = 0;

    for i in 0..data.len().saturating_sub(4) {
        if data[i] == 0x48
            && data[i + 1] == 0x89
            && (data[i + 2] == 0xE5 || (data[i + 2] & 0xC0) == 0x40)
        {
            x64 += 1;
        }

        if data[i] == 0x55 && data[i + 1] == 0x48 && data[i + 2] == 0x89 && data[i + 3] == 0xE5 {
            x64 += 3;
        }

        if data[i] == 0x55 && (data[i + 1] == 0x89 || data[i + 1] == 0x8B) && (data[i + 2] == 0xE5 || data[i + 2] == 0xEC) {
            x86 += 3;
        }

        if (data[i] == 0x89 && data[i + 1] == 0xE5) || (data[i] == 0x8B && data[i + 1] == 0xEC) {
            x86 += 1;
        }

        let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
        if word == 0xA9BF7BFD || (word & 0xFFC07FFF) == 0xD10003FF || word == 0xD503233F {
            arm64 += 2;
        }
    }

    if arm64 > x64 && arm64 > x86 && arm64 > 0 {
        "arm64"
    } else if x86 > x64 && x86 > 0 {
        "x86"
    } else {
        "x86-64"
    }
}

impl Parsed {
    pub fn sectionAt(&self, address: u64) -> Option<&Section> {
        self.sections.iter().find(|s| {
            let end = s.address.saturating_add(s.size);
            address >= s.address && address < end
        })
    }

    pub fn sectionName(&self, address: u64) -> String {
        self.sectionAt(address).map(|s| s.name.clone()).unwrap_or_default()
    }

    pub fn isExecutable(&self, address: u64) -> bool {
        self.sectionAt(address).map(|s| s.executable).unwrap_or(false)
    }

    pub fn read(&self, data: &[u8], address: u64, max: usize) -> Option<Vec<u8>> {
        let section = self.sectionAt(address)?;
        let delta = address - section.address;
        let end = section.address.saturating_add(section.size);
        let available = (end - address).min(max as u64) as usize;
        let mut out = Vec::with_capacity(available);

        for i in 0..available {
            let within = delta + i as u64;
            if within < section.rawSize {
                let pos = section.offset.saturating_add(within) as usize;
                out.push(data.get(pos).copied().unwrap_or(0));
            } else {
                out.push(0);
            }
        }

        Some(out)
    }

    pub fn vaToOffset(&self, address: u64) -> Option<u64> {
        let section = self.sectionAt(address)?;
        let delta = address - section.address;

        if delta < section.rawSize {
            Some(section.offset + delta)
        } else {
            None
        }
    }

    pub fn offsetToVa(&self, offset: u64) -> Option<u64> {
        for section in &self.sections {
            if offset >= section.offset && offset < section.offset.saturating_add(section.rawSize) {
                return Some(section.address + (offset - section.offset));
            }
        }

        None
    }

    pub fn offsetToSection(&self, offset: u64) -> Option<&Section> {
        self.sections.iter().find(|s| offset >= s.offset && offset < s.offset.saturating_add(s.rawSize))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsesRawBytes() {
        let parsed = parse(&[0x90; 16]).unwrap();

        assert_eq!(parsed.format, "Raw");
        assert_eq!(parsed.sections.len(), 1);
        assert_eq!(parsed.sections[0].size, 16);
    }

    #[test]
    fn fallsBackToRawForBrokenPe() {
        let mut data = vec![0u8; 64];
        data[0] = b'M';
        data[1] = b'Z';

        let parsed = parse(&data).unwrap();

        assert_eq!(parsed.format, "Raw");
    }
}
