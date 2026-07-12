//! COOVarItem parser — VarItem tail of Prohi.dic (prohibition→replacements).
//!
//! Format (after TRIE body):
//!   u32 count
//!   per record: u32 byte_length, then UTF-16LE NUL-terminated string.
//!   String split on last ',' (U+002C): head=prohibited, tail=replacement.

use std::collections::HashMap;
use std::io::Read;

#[derive(Debug, Clone)]
pub struct ProhiEntry {
    pub word: String,
    pub replacements: Vec<String>,
}

fn parse_varitem_section(data: &[u8], trie_end: usize) -> Option<(u32, Vec<String>)> {
    if trie_end + 4 > data.len() { return None; }
    let count = u32::from_le_bytes(data[trie_end..trie_end + 4].try_into().ok()?);
    let mut pos = trie_end + 4;
    let mut records = Vec::with_capacity(count as usize);

    for _ in 0..count {
        if pos + 4 > data.len() { break; }
        let byte_len = u32::from_le_bytes(data[pos..pos + 4].try_into().ok()?) as usize;
        pos += 4;
        if pos + byte_len > data.len() { break; }
        let raw = &data[pos..pos + byte_len];
        let mut u16_words = Vec::with_capacity(raw.len() / 2);
        for chunk in raw.chunks_exact(2) {
            let w = u16::from_le_bytes([chunk[0], chunk[1]]);
            if w == 0 { break; }
            u16_words.push(w);
        }
        records.push(String::from_utf16_lossy(&u16_words));
        pos += byte_len;
    }
    Some((count, records))
}

fn find_trie_end(data: &[u8]) -> Option<usize> {
    let magic = b"TRIE v2.0.0.1 by CCM in Createtopsoft ";
    let trie_off = data.windows(magic.len()).position(|w| w == magic)?;
    let mut p = trie_off + 0x26 + 4 + 2 + 512;
    // After root_table: count_A, cB, count_C, cD (each u32 LE).
    let _count_a = u32::from_le_bytes(data[p..p+4].try_into().ok()?) as usize; p += 4;
    let c_b = u32::from_le_bytes(data[p..p+4].try_into().ok()?) as usize; p += 4;
    let _count_c = u32::from_le_bytes(data[p..p+4].try_into().ok()?) as usize; p += 4;
    let c_d = u32::from_le_bytes(data[p..p+4].try_into().ok()?) as usize;
    Some(p + 4 + c_b * 4 + c_b * 4 + c_d)
}

/// Replacement map from a VarItemDic file (e.g. Prohi.dic).
pub fn load_replacements(path: &str) -> HashMap<String, Vec<String>> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(_) => return HashMap::new(),
    };
    let mut data = Vec::new();
    if file.read_to_end(&mut data).is_err() { return HashMap::new(); }

    if !data.windows(24).any(|w| w == b"Variable item dictionary") {
        return HashMap::new();
    }
    let trie_end = match find_trie_end(&data) {
        Some(e) => e,
        None => return HashMap::new(),
    };
    let (_count, records) = match parse_varitem_section(&data, trie_end) {
        Some(r) => r,
        None => return HashMap::new(),
    };

    let mut replacements = HashMap::new();
    for record in &records {
        if let Some(i) = record.rfind('\u{002C}') {
            let word = record[..i].trim().to_string();
            let repl = record[i + 1..].trim().to_string();
            if !word.is_empty() && !repl.is_empty() {
                replacements.entry(word).or_insert_with(Vec::new).push(repl);
            }
        }
    }
    replacements
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_prohi_replacements() {
        let path = match crate::test_db_dir() {
            Some(d) => format!("{d}/Prohi.dic"),
            None => { eprintln!("no dictionary — skipping"); return; }
        };
        let reps = load_replacements(&path);
        assert!(!reps.is_empty());
        assert!(reps.values().any(|v| v.iter().any(|s| s.contains("성능"))));
    }

    #[test]
    fn test_load_nonexistent() {
        assert!(load_replacements("/nonexistent/path.dic").is_empty());
    }
}
