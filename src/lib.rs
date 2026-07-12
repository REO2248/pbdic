//! pbdic — Pilbong `.dic` loader (Red Star OS 3.0 libPBE.so.2).

pub mod trie;
pub mod wordinfo;
pub mod varitem;
pub mod prohi;
pub mod userdic;

pub use prohi::ProhiDetector;
pub use trie::Trie2;
pub use userdic::UserDictionary;
pub use wordinfo::CookWordInfo;

use std::collections::HashSet;

const TRIE_MAGIC: &[u8; 38] = b"TRIE v2.0.0.1 by CCM in Createtopsoft ";

/// Main.dic bundle: TRIE + WORD_INFO, decoded from one blob read.
#[derive(Clone)]
pub struct MainDictionary {
    pub trie: Trie2,
    pub standalone_indices: HashSet<u32>,
    pub pos_map: Vec<Vec<u8>>,
    pub flags_map: Vec<u8>,
    pub word_infos: Vec<CookWordInfo>,
}

/// Full `.dic` bundle, each file read once. `Main.dic`'s TRIE and WORD_INFO
/// come from the same blob (legacy `EngineState::new` re-read it 3×).
pub struct PbDictionary {
    pub main: MainDictionary,
    pub prohi: ProhiDetector,
    pub kgram: Option<Trie2>,
    pub rule: Option<Trie2>,
    pub combword: Option<Trie2>,
    pub fname: Option<Trie2>,
    pub lname: Option<Trie2>,
    pub user_dic: Option<UserDictionary>,
}

fn trie_offset(blob: &[u8]) -> Option<usize> {
    blob.windows(TRIE_MAGIC.len()).position(|w| w == TRIE_MAGIC)
}

/// Byte offset where the TRIE body ends (tail section begins).
pub fn trie_body_end(blob: &[u8]) -> Option<usize> {
    let off = trie_offset(blob)?;
    let p = off + 0x26 + 4 + 2 + 512;
    let c_b = u32::from_le_bytes(blob[p + 4..p + 8].try_into().ok()?) as usize;
    let c_d = u32::from_le_bytes(blob[p + 12..p + 16].try_into().ok()?) as usize;
    Some(p + 16 + c_b * 4 + c_b * 4 + c_d)
}

/// Decode Main.dic bytes (with wrapper) into TRIE + WORD_INFO.
pub fn parse_main(blob: Vec<u8>) -> Result<MainDictionary, String> {
    let off = trie_offset(&blob).ok_or("TRIE magic not found")?;
    let trie = Trie2::parse_from_blob(&blob[off..])?;
    let end = trie_body_end(&blob).ok_or("TRIE body end not computable")?;
    let (standalone_indices, pos_map, flags_map, word_infos) =
        wordinfo::parse_word_info_full(&blob, end);
    Ok(MainDictionary { trie, standalone_indices, pos_map, flags_map, word_infos })
}

impl PbDictionary {
    pub fn load(dir: &str) -> Result<Self, String> {
        let base = dir.trim_end_matches('/');
        let main = parse_main(std::fs::read(format!("{base}/Main.dic"))
            .map_err(|e| format!("Main.dic: {e}"))?)?;
        let prohi = ProhiDetector::load(&format!("{base}/Prohi.dic"))?;
        Ok(Self {
            main,
            prohi,
            kgram: Trie2::load(&format!("{base}/KGram.dic")).ok(),
            rule: Trie2::load(&format!("{base}/Rule.dic")).ok(),
            combword: Trie2::load(&format!("{base}/Unknown/CombWord.dic")).ok(),
            fname: Trie2::load(&format!("{base}/Unknown/FName.dic")).ok(),
            lname: Trie2::load(&format!("{base}/Unknown/LName.dic")).ok(),
            user_dic: UserDictionary::load(&format!("{base}/User.dic")).ok(),
        })
    }
}

/// Resolve the dictionary directory: `PBDIC_DB` env var if set, else the
/// bundled `data/database/` shipped in this crate's manifest dir.
/// Returns None if neither looks like a database.
#[cfg(test)]
pub(crate) fn test_db_dir() -> Option<String> {
    let env = std::env::var("PBDIC_DB").ok();
    let bundled = format!("{}/data/database", env!("CARGO_MANIFEST_DIR"));
    for dir in env.into_iter().chain(std::iter::once(bundled)) {
        if std::path::Path::new(&format!("{dir}/Main.dic")).exists() {
            return Some(dir);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_loads_and_single_read_matches() {
        let dir = match test_db_dir() {
            Some(d) => d,
            None => { eprintln!("no dictionary found — skipping"); return; }
        };
        let dict = PbDictionary::load(&dir).unwrap();
        assert!(dict.main.trie.terminal_count() > 80_000);
        assert!(!dict.main.word_infos.is_empty());
        assert!(dict.prohi.word_count() > 800);
        assert!(dict.kgram.is_some());

        // Trie built from the bundle's single read must match Trie2::load.
        let direct = Trie2::load(&format!("{dir}/Main.dic")).unwrap();
        assert_eq!(dict.main.trie.terminal_count(), direct.terminal_count());
        for w in &["학교", "안녕", "문화어"] {
            assert_eq!(dict.main.trie.find_key_value(w), direct.find_key_value(w));
        }
    }
}
