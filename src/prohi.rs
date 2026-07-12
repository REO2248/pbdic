//! Prohibition detector — Prohi.dic (TRIE + VarItem replacements).

use std::collections::HashMap;
use crate::trie::Trie2;

#[derive(Debug, Clone)]
pub struct ProhiResult {
    pub word: String,
    pub replacements: Vec<String>,
}

pub struct ProhiDetector {
    trie: Option<Trie2>,
    replacements: HashMap<String, Vec<String>>,
}

impl ProhiDetector {
    pub fn load(path: &str) -> Result<Self, String> {
        let trie = Trie2::load(path).ok();
        let replacements = crate::varitem::load_replacements(path);
        Ok(Self { trie, replacements })
    }

    pub fn check(&self, w: &str) -> bool {
        self.trie.as_ref().is_some_and(|t| t.find(w))
    }

    pub fn check_with_replacements(&self, w: &str) -> Option<ProhiResult> {
        if !self.check(w) {
            return None;
        }
        let reps = self.replacements.get(w).cloned().unwrap_or_default();
        Some(ProhiResult {
            word: w.to_string(),
            replacements: reps,
        })
    }

    pub fn get_replacements(&self, w: &str) -> Vec<String> {
        self.replacements.get(w).cloned().unwrap_or_default()
    }

    pub fn word_count(&self) -> usize {
        self.trie.as_ref().map_or(0, |t| t.terminal_count())
    }

    pub fn replacement_count(&self) -> usize {
        self.replacements.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prohi() -> Option<ProhiDetector> {
        let dir = crate::test_db_dir()?;
        ProhiDetector::load(&format!("{dir}/Prohi.dic")).ok()
    }

    #[test]
    fn test_load_prohi() {
        let d = match prohi() { Some(d) => d, None => { eprintln!("no dictionary — skipping"); return; } };
        assert!(d.word_count() > 800);
        assert!(d.replacement_count() > 100);
        // 테스트 → 성능비교시험
        assert!(d.check("테스트"));
        let reps = d.get_replacements("테스트");
        assert!(!reps.is_empty());
    }

    #[test]
    fn test_check_with_replacements() {
        let d = match prohi() { Some(d) => d, None => { eprintln!("no dictionary — skipping"); return; } };
        // Non-prohibited word
        assert!(d.check_with_replacements("사랑").is_none());
        // Prohibited word with replacement
        if let Some(result) = d.check_with_replacements("테스트") {
            assert_eq!(result.word, "테스트");
            assert!(!result.replacements.is_empty());
        }
    }
}
