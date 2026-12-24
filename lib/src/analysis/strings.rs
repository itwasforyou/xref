use crate::bin::Parsed;
use crate::util::types::StringItem;

const minAscii: usize = 5;
const minUtf16: usize = 4;

fn printable(b: u8) -> bool {
    b >= 0x20 && b < 0x7f
}

pub fn extract(data: &[u8], parsed: &Parsed) -> Vec<StringItem> {
    let mut items: Vec<StringItem> = Vec::new();

    for section in &parsed.sections {
        if section.kind == "header" || section.rawSize == 0 || section.offset >= data.len() as u64 {
            continue;
        }

        if section.executable && parsed.format != "Raw" {
            continue;
        }

        let start = section.offset as usize;
        let end = section.offset.saturating_add(section.rawSize).min(data.len() as u64) as usize;
        let bytes = &data[start..end];
        let mut i = 0usize;

        while i < bytes.len() {
            if !printable(bytes[i]) {
                i += 1;
                continue;
            }

            if i + 1 < bytes.len() && bytes[i + 1] == 0 {
                let mut j = i;
                let mut text = String::new();

                while j + 1 < bytes.len() && printable(bytes[j]) && bytes[j + 1] == 0 {
                    text.push(bytes[j] as char);
                    j += 2;
                }

                if text.len() >= minUtf16 && j + 1 < bytes.len() && bytes[j] == 0 && bytes[j + 1] == 0 {
                    items.push(StringItem {
                        address: section.address + i as u64,
                        offset: section.offset + i as u64,
                        length: text.len() as u32,
                        value: text,
                        encoding: "utf-16le".into(),
                        section: section.name.clone(),
                    });
                    i = j + 2;
                    continue;
                }
            }

            let mut j = i;

            while j < bytes.len() && printable(bytes[j]) {
                j += 1;
            }

            if j - i >= minAscii {
                let text = String::from_utf8_lossy(&bytes[i..j]).to_string();

                items.push(StringItem {
                    address: section.address + i as u64,
                    offset: section.offset + i as u64,
                    length: text.len() as u32,
                    value: text,
                    encoding: "ascii".into(),
                    section: section.name.clone(),
                });
            }

            i = j;
        }
    }

    items.sort_by(|a, b| a.address.cmp(&b.address).then(a.encoding.cmp(&b.encoding)));
    items.dedup_by(|a, b| a.address == b.address && a.value == b.value);
    items
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bin;

    #[test]
    fn findsAsciiAndUtf16() {
        let mut data = Vec::new();
        data.extend_from_slice(b"abc\0short\0hello world\0");
        data.extend_from_slice(&[0u8, 0, 0]);
        for ch in "wide text".bytes() {
            data.push(ch);
            data.push(0);
        }
        data.extend_from_slice(&[0, 0]);
        let parsed = bin::parse(&data).unwrap();
        let items = extract(&data, &parsed);

        assert_eq!(items.len(), 3);
        assert_eq!(items[0].value, "short");
        assert_eq!(items[0].encoding, "ascii");
        assert_eq!(items[1].value, "hello world");
        assert_eq!(items[2].value, "wide text");
        assert_eq!(items[2].encoding, "utf-16le");
        assert_eq!(items[2].address, items[0].address + 6 + 12 + 3);
    }

    #[test]
    fn skipsHeaders() {
        let data = b"plain text here".to_vec();
        let mut parsed = bin::parse(&data).unwrap();
        parsed.sections[0].kind = "header".into();

        assert!(extract(&data, &parsed).is_empty());
    }

    #[test]
    fn skipsCodeSections() {
        let data = b"plain text here".to_vec();
        let mut parsed = bin::parse(&data).unwrap();
        parsed.format = "PE32+".into();
        parsed.sections[0].executable = true;

        assert!(extract(&data, &parsed).is_empty());
    }
}
