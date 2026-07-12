//! COOKWordInfo parser — POS data from the Main.dic WORD_INFO tail.

use std::collections::HashSet;

/// POS major categories that can stand alone as words.
const INDEPENDENT_POS: &[u8] = &[
    0, 1, 2, 4, 8, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22,
];

/// A single POS entry. Layout on disk: pos_major (1B), pos_flags (1B = count),
/// then `pos_flags` u16 when pos_major==0 (Noun), else `pos_flags` u8.
#[derive(Debug, Clone)]
pub struct CookWordInfoEntry {
    pub pos_type: u8,
    pub mean_values: Vec<u16>,
}

#[derive(Debug, Clone)]
pub struct CookWordInfo {
    pub pos_bitmask: u32,
    pub category: u32,
    pub pos_types: Vec<u8>,
    pub entries: Vec<CookWordInfoEntry>,
}

impl CookWordInfo {
    /// First meaning code for the POS entry whose `pos_type == category`, or 0xFF.
    /// Port of COOKMADicMgr::GetMean (@ 0x45ba0).
    pub fn get_mean(&self, category: u8) -> u8 {
        for e in &self.entries {
            if e.pos_type == category {
                return e.mean_values.first().copied().unwrap_or(0xFF) as u8;
            }
        }
        0xFF
    }

    /// Port of COOKMADicMgr::HasMean (@ 0x45ab0).
    pub fn has_mean(&self, category: u8, value: u16) -> bool {
        self.entries.iter()
            .find(|e| e.pos_type == category)
            .map_or(false, |e| e.mean_values.iter().any(|&v| v == value))
    }
}

/// Parse WORD_INFO tail of Main.dic.
/// Returns (standalone_indices, pos_map, flags_map, word_infos).
pub fn parse_word_info_full(file_data: &[u8], trie_end: usize) -> (HashSet<u32>, Vec<Vec<u8>>, Vec<u8>, Vec<CookWordInfo>) {
    let mut standalone = HashSet::new();
    let mut pos_map: Vec<Vec<u8>> = Vec::new();
    let mut flags_map: Vec<u8> = Vec::new();
    let mut word_infos: Vec<CookWordInfo> = Vec::new();

    if trie_end + 4 > file_data.len() {
        return (standalone, pos_map, flags_map, word_infos);
    }

    let count = u32::from_le_bytes([
        file_data[trie_end], file_data[trie_end + 1],
        file_data[trie_end + 2], file_data[trie_end + 3],
    ]) as usize;
    let mut pos = trie_end + 4;

    for idx in 0..count {
        if pos >= file_data.len() { break; }
        let pos_count = file_data[pos] as usize;
        pos += 1;
        if pos + 4 > file_data.len() { break; }
        let extra = u32::from_le_bytes([file_data[pos], file_data[pos+1], file_data[pos+2], file_data[pos+3]]);
        pos += 4;

        let mut pos_entries = Vec::new();
        let mut pos_bitmask: u32 = 0;
        let mut has_independent = false;
        let mut first_pos_byte = 0u8;
        let mut full_entries = Vec::new();
        for j in 0..pos_count {
            if pos + 2 > file_data.len() { break; }
            let pos_major = file_data[pos]; pos += 1;
            pos_bitmask |= 1u32 << (pos_major as u32);
            let pos_flags = file_data[pos] as usize; pos += 1;

            let extra_size = match pos_major {
                0 => pos_flags * 2,
                3 | 7 => pos_flags + 4,
                _ => pos_flags,
            };
            if pos + extra_size > file_data.len() { break; }

            let mut mean_values: Vec<u16> = Vec::new();
            if pos_major == 0 {
                for k in 0..pos_flags {
                    let off = pos + k * 2;
                    mean_values.push(u16::from_le_bytes([file_data[off], file_data[off + 1]]));
                }
            } else {
                for k in 0..pos_flags {
                    mean_values.push(file_data[pos + k] as u16);
                }
            }
            pos += extra_size;

            pos_entries.push(pos_major);
            full_entries.push(CookWordInfoEntry { pos_type: pos_major, mean_values });
            if j == 0 { first_pos_byte = pos_major; }
            if INDEPENDENT_POS.contains(&pos_major) { has_independent = true; }
        }

        if has_independent { standalone.insert(idx as u32); }
        word_infos.push(CookWordInfo {
            pos_bitmask, category: extra,
            pos_types: pos_entries.clone(), entries: full_entries,
        });
        pos_map.push(pos_entries);
        flags_map.push(first_pos_byte);
    }

    (standalone, pos_map, flags_map, word_infos)
}
