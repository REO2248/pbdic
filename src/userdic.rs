//! User dictionary — plain-text supplement to the TRIE (COOKMADicMgr port).

use std::collections::HashSet;
use std::io::{BufRead, Write};

pub struct UserDictionary {
    words: HashSet<String>,
    path: Option<String>,
}

impl UserDictionary {
    pub fn new() -> Self {
        Self {
            words: HashSet::new(),
            path: None,
        }
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("open {path}: {e}"))?;
        let mut words = HashSet::new();
        for line in std::io::BufReader::new(file).lines() {
            let w = line.map_err(|e| format!("read: {e}"))?;
            let w = w.trim().to_string();
            if !w.is_empty() {
                words.insert(w);
            }
        }
        Ok(Self {
            words,
            path: Some(path.to_string()),
        })
    }

    pub fn save(&self) -> Result<(), String> {
        if let Some(ref path) = self.path {
            let mut file = std::fs::File::create(path)
                .map_err(|e| format!("create {path}: {e}"))?;
            let mut sorted: Vec<&String> = self.words.iter().collect();
            sorted.sort();
            for word in &sorted {
                writeln!(file, "{word}")
                    .map_err(|e| format!("write: {e}"))?;
            }
        }
        Ok(())
    }

    pub fn insert_word(&mut self, word: &str) -> bool {
        if word.is_empty() {
            return false;
        }
        let added = self.words.insert(word.to_string());
        if added {
            let _ = self.save();
        }
        added
    }

    pub fn delete_word(&mut self, word: &str) -> bool {
        let removed = self.words.remove(word);
        if removed {
            let _ = self.save();
        }
        removed
    }

    pub fn contains(&self, word: &str) -> bool {
        self.words.contains(word)
    }

    pub fn len(&self) -> usize {
        self.words.len()
    }

    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    pub fn words(&self) -> impl Iterator<Item = &String> {
        self.words.iter()
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_insert_delete() {
        let mut dic = UserDictionary::new();
        assert!(dic.is_empty());

        assert!(dic.insert_word("테스트"));
        assert!(dic.contains("테스트"));
        assert_eq!(dic.len(), 1);

        // Duplicate insert returns false
        assert!(!dic.insert_word("테스트"));
        assert_eq!(dic.len(), 1);

        assert!(dic.delete_word("테스트"));
        assert!(!dic.contains("테스트"));
        assert!(dic.is_empty());

        // Delete non-existent returns false
        assert!(!dic.delete_word("없는단어"));
    }

    #[test]
    fn test_empty_word() {
        let mut dic = UserDictionary::new();
        assert!(!dic.insert_word(""));
        assert!(!dic.delete_word(""));
    }
}
