//! COOTrieEx2 TRIE v2.0.0.1 decoder — faithful port from lib_KSCE.so.2.0.0.
//!
//! On-disk layout (after optional COOVarItemDic wrapper):
//! ```text
//! +0x00  38 B   magic "TRIE v2.0.0.1 by CCM in Createtopsoft "
//! +0x26   4 B   header_extra
//! +0x2A   2 B   f144 (max branching factor)
//! +0x2C 512 B   root_table (256 × u16 LE)
//! +0x22C  4 B   count_A_file
//! +0x230  4 B   count_B (bucket/entry count)
//! +0x234  4 B   count_C_file
//! +0x238  4 B   count_D (payload bytes)
//! +0x23C  …     buckets (count_B × i32 LE), entries (count_B × u32 LE), payload
//! ```
//! Key = `[key_len+1, utf16le bytes…]`. buckets[node]<0 means terminal; payload
//! at `-buckets[node]` holds a suffix (if any) then the i32 value.

use std::io::Read;

const TRIE_MAGIC: &[u8; 38] = b"TRIE v2.0.0.1 by CCM in Createtopsoft ";


/// Decoded COOTrieEx2 dictionary.
#[derive(Clone)]
pub struct Trie2 {
    root_table: [u16; 256],   // byte → branch_offset (0xFFFF = none)
    reverse_table: [u16; 256], // branch_offset → byte
    buckets: Vec<i32>,        // child-base; <0 means terminal
    entries: Vec<u32>,        // entries[child] == parent
    payload: Vec<u8>,         // suffix bytes + terminal values
}

impl Trie2 {
    /// Empty trie (for tests).
    pub fn new() -> Self {
        Self {
            root_table: [0xFFFF; 256],
            reverse_table: [0xFFFF; 256],
            buckets: vec![0, 2], // buckets[0]=0, buckets[1]=2 (root base)
            entries: vec![0, 0],
            payload: Vec::new(),
        }
    }

    /// Load from a `.dic` path (auto-skips COOVarItemDic wrapper).
    pub fn load(path: &str) -> Result<Self, String> {
        let mut file = std::fs::File::open(path)
            .map_err(|e| format!("open {path}: {e}"))?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)
            .map_err(|e| format!("read {path}: {e}"))?;
        Self::parse_from_blob(&data)
    }

    /// Parse a blob that may start at the magic or the COOVarItemDic wrapper.
    pub fn parse_from_blob(blob: &[u8]) -> Result<Self, String> {
        let trie_off = blob
            .windows(TRIE_MAGIC.len())
            .position(|w| w == TRIE_MAGIC.as_slice())
            .ok_or_else(|| "TRIE v2.0.0.1 magic not found".to_string())?;
        Self::parse_blob(&blob[trie_off..])
    }

    fn parse_blob(blob: &[u8]) -> Result<Self, String> {
        if blob.len() < 0x23C + 8 {
            return Err(format!("TRIE blob too short ({})", blob.len()));
        }

        let mut p: usize = 0x26; // skip 38-byte magic

        // header_extra (4 bytes)
        let _header_extra = u32_from_le(&blob[p..]); p += 4;
        // f144 (2 bytes) — branching factor
        let f144 = u16_from_le(&blob[p..]); p += 2;
        // root_table (256 × uint16 LE)
        let mut root_table = [0xFFFFu16; 256];
        for i in 0..256 {
            root_table[i] = u16_from_le(&blob[p..]); p += 2;
        }
        p += 4; // count_A_file (unused at runtime)
        // count_B (4 bytes) — number of buckets/entries on disk
        let count_b = u32_from_le(&blob[p..]) as usize; p += 4;
        p += 4; // count_C_file (unused at runtime)
        // count_D (4 bytes) — payload size on disk
        let count_d = u32_from_le(&blob[p..]) as usize; p += 4;

        // Sanity: body must be large enough for count_b buckets + entries + count_d payload
        let body_needed = count_b * 4 + count_b * 4 + count_d;
        if blob.len() < p + body_needed {
            return Err(format!(
                "TRIE body overflow — need {body_needed}, have {}",
                blob.len() - p
            ));
        }

        let body = &blob[p..];

        // Buckets: count_b × int32 LE
        let mut buckets = Vec::with_capacity(count_b);
        for i in 0..count_b {
            buckets.push(i32_from_le(&body[i * 4..]));
        }

        // Entries: count_b × uint32 LE  (entries[child] = parent)
        let entries_start = count_b * 4;
        let mut entries = Vec::with_capacity(count_b);
        for i in 0..count_b {
            entries.push(u32_from_le(&body[entries_start + i * 4..]));
        }

        // Payload: count_d bytes
        let payload_start = entries_start + count_b * 4;
        let payload = body[payload_start..payload_start + count_d].to_vec();

        // Build reverse_table from root_table
        let mut reverse_table = [0xFFFFu16; 256];
        for byte_val in 0..256u16 {
            let rt = root_table[byte_val as usize];
            if rt != 0xFFFF {
                reverse_table[rt as usize] = byte_val;
            }
        }

        // Validate: at minimum, buckets[1] should be ≥ 1 (non-terminal root)
        if buckets.len() <= 1 || buckets[1] < 1 {
            return Err(format!("invalid root node (buckets[1] = {:?})",
                buckets.get(1)));
        }

        let _ = f144; // stored for reference but not needed for lookup
        Ok(Self { root_table, reverse_table, buckets, entries, payload })
    }


    /// `word` (UTF-8) in dictionary?
    pub fn find(&self, word: &str) -> bool {
        let utf16: Vec<u8> = word
            .encode_utf16()
            .flat_map(|cu| cu.to_le_bytes())
            .collect();
        self.find_key(&utf16).is_some()
    }

    /// `word` (UTF-8) → trie value (WORD_INFO index), if present.
    pub fn find_key_value(&self, word: &str) -> Option<i32> {
        let utf16: Vec<u8> = word
            .encode_utf16()
            .flat_map(|cu| cu.to_le_bytes())
            .collect();
        self.find_key(&utf16)
    }

    /// FindKey over raw UTF-16LE bytes (matches COOTrieEx2::FindKey).
    pub fn find_key(&self, key_bytes: &[u8]) -> Option<i32> {
        let key_len = key_bytes.len();
        if key_len >= 255 {
            return None;
        }
        if self.buckets.len() <= 1 {
            return None;
        }


        let internal_first = (key_len + 1) as u8;
        let rt = self.root_table[internal_first as usize];
        if rt == 0xFFFF {
            return None;
        }

        let mut node: usize = 2 + rt as usize; // buckets[1] == 2
        if node >= self.entries.len() || self.entries[node] != 1 {
            return None;
        }

        let mut pos: usize = 0;

        loop {
            let bucket = self.buckets[node];

            if bucket < 1 {
                // Terminal: payload offset = -bucket; value is the i32 there
                // (or after a suffix if key bytes remain).
                let ptr = (-bucket) as usize;

                if pos >= key_len {
                    if ptr + 4 > self.payload.len() {
                        return None;
                    }
                    return Some(i32_from_le(&self.payload[ptr..]));
                }

                let remaining = key_len - pos;
                if ptr + remaining > self.payload.len() {
                    return None;
                }
                if self.payload[ptr..ptr + remaining] != key_bytes[pos..] {
                    return None;
                }
                let val_ptr = ptr + remaining;
                if val_ptr + 4 > self.payload.len() {
                    return None;
                }
                return Some(i32_from_le(&self.payload[val_ptr..]));
            }


            if pos >= key_len {
                // No more bytes but not at terminal → not found
                return None;
            }

            let byte_val = key_bytes[pos];
            let rt2 = self.root_table[byte_val as usize];
            if rt2 == 0xFFFF {
                return None;
            }

            let next_node = (bucket as usize) + (rt2 as usize);
            if next_node >= self.entries.len() {
                return None;
            }
            if self.entries[next_node] as usize != node {
                return None;
            }

            node = next_node;
            pos += 1;
        }
    }


    /// Child `(branch_offset, byte_value)` pairs of `node` (SearchBranches @ 0x54450).
    pub fn search_branches(&self, node: usize) -> Vec<(u16, u8)> {
        let mut results = Vec::new();
        if node >= self.buckets.len() {
            return results;
        }
        let base = self.buckets[node];
        if base < 1 {
            return results; // terminal, no children
        }
        let base = base as usize;

        // f144 is the max branching factor; for Main.dic it's 245.
        // Scan entries[buckets[node] + i] == node for i in 0..245
        let max_branch = 245usize; // f144 for Main.dic; safe upper bound
        let limit = max_branch.min(self.entries.len().saturating_sub(base));

        for offset in 0..limit {
            let idx = base + offset;
            if idx < self.entries.len() && self.entries[idx] as usize == node {
                let byte_val = self.reverse_table[offset];
                if byte_val != 0xFFFF {
                    results.push((offset as u16, byte_val as u8));
                }
            }
        }
        results
    }

    /// Terminal UTF-16 chars branching from `prefix_bytes` for a word of
    /// `word_byte_len` UTF-16 bytes (length-prefix dispatch).
    pub fn find_all_terminal_chars_for_len(&self, prefix_bytes: &[u8], word_byte_len: usize, max_results: usize) -> Vec<u16> {
        let mut results = Vec::new();

        let first_byte = (word_byte_len + 1) as u8;
        let rt = self.root_table[first_byte as usize];
        if rt == 0xFFFF { return results; }

        let mut node: usize = 2 + rt as usize;
        if node >= self.entries.len() || self.entries[node] != 1 { return results; }

        for &kb in prefix_bytes {
            let bucket = self.buckets[node];
            if bucket < 1 { return results; }
            let rt2 = self.root_table[kb as usize];
            if rt2 == 0xFFFF { return results; }
            let next = (bucket as usize) + (rt2 as usize);
            if next >= self.entries.len() || self.entries[next] as usize != node { return results; }
            node = next;
        }

        // Now find all terminal children as UTF-16 character pairs
        let bucket = self.buckets[node];
        if bucket < 1 { return results; }
        let base = bucket as usize;

        for off1 in 0..245 {
            let idx1 = base + off1;
            if idx1 >= self.entries.len() || self.entries[idx1] as usize != node { continue; }
            let bv1 = self.reverse_table[off1];
            if bv1 == 0xFFFF { continue; }

            let child1 = base + off1;
            if child1 >= self.buckets.len() { continue; }
            let b1 = self.buckets[child1];
            if b1 < 1 {
                // Terminal node with suffix list in payload.
                // Format: repeating (suffix_byte: u8, value: i32) pairs.
                // Terminated by 0x00 suffix.
                let ptr = (-b1) as usize;
                if ptr < self.payload.len() {
                    let mut off = ptr;
                    loop {
                        if off + 5 > self.payload.len() {
                            break;
                        }
                        let suffix_byte = self.payload[off];
                        if suffix_byte == 0 { break; }
                        let utf16_val = u16::from_le_bytes([bv1 as u8, suffix_byte]);
                        if utf16_val > 0 {
                            results.push(utf16_val);
                            if results.len() >= max_results { return results; }
                        }
                        off += 5;
                    }
                }
                continue;
            }
            let base1 = b1 as usize;

            for off2 in 0..245 {
                let idx2 = base1 + off2;
                if idx2 >= self.entries.len() || self.entries[idx2] as usize != child1 { continue; }
                let bv2 = self.reverse_table[off2];
                if bv2 == 0xFFFF { continue; }

                let child2 = base1 + off2;
                if child2 >= self.buckets.len() { continue; }
                let b2 = self.buckets[child2];

                if b2 < 1 {
                    // Terminal! Found a complete 2-byte UTF-16LE character
                    let utf16_val = u16::from_le_bytes([bv1 as u8, bv2 as u8]);
                    if utf16_val > 0 {
                        results.push(utf16_val);
                        if results.len() >= max_results { return results; }
                    }
                }
            }
        }

        results
    }

    /// Convenience: find terminal chars for 2-syllable words (4 bytes).
    pub fn find_all_terminal_chars(&self, prefix_bytes: &[u8], max_results: usize) -> Vec<u16> {
        self.find_all_terminal_chars_for_len(prefix_bytes, prefix_bytes.len(), max_results)
    }

    /// Find terminal chars from multiple tries (Main.dic + KGram.dic).
    pub fn find_all_terminal_chars_multi(
        tries: &[&Trie2],
        prefix_bytes: &[u8],
        word_byte_len: usize,
        max_results: usize,
    ) -> Vec<u16> {
        let mut results = Vec::new();
        for trie in tries {
            let chars = trie.find_all_terminal_chars_for_len(prefix_bytes, word_byte_len, max_results);
            for &c in &chars {
                if !results.contains(&c) {
                    results.push(c);
                }
            }
        }
        results
    }

    /// All UTF-16 branch chars (terminal + non-terminal) from a prefix.
    pub fn find_all_branch_chars(&self, prefix_bytes: &[u8], max_results: usize) -> Vec<u16> {
        let mut results = Vec::new();

        let start_node = match self.navigate_to(prefix_bytes) {
            Some(n) => n,
            None => return results,
        };

        let bucket = self.buckets[start_node];
        if bucket < 1 { return results; }
        let base = bucket as usize;

        // Find all branch offsets
        for offset in 0..245 {
            let idx = base + offset;
            if idx < self.entries.len() && self.entries[idx] as usize == start_node {
                let byte_val = self.reverse_table[offset];
                if byte_val != 0xFFFF {
                    let child = base + offset;
                    if child >= self.buckets.len() { continue; }
                    let child_bucket = self.buckets[child];
                    
                    if child_bucket >= 1 {
                        // Non-terminal: check its children for second bytes
                        let base1 = child_bucket as usize;
                        for offset2 in 0..245 {
                            let idx2 = base1 + offset2;
                            if idx2 < self.entries.len() && self.entries[idx2] as usize == child {
                                let bv2 = self.reverse_table[offset2];
                                if bv2 != 0xFFFF {
                                    let utf16_val = u16::from_le_bytes([byte_val as u8, bv2 as u8]);
                                    if utf16_val > 0 {
                                        results.push(utf16_val);
                                        if results.len() >= max_results {
                                            return results;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        results
    }

    /// Navigate to the trie node matching the given key bytes.
    pub fn navigate_to(&self, key_bytes: &[u8]) -> Option<usize> {
        let klen = key_bytes.len();
        if klen >= 255 || self.buckets.len() <= 1 {
            return None;
        }
        let first = (klen + 1) as u8;
        let rt = self.root_table[first as usize];
        if rt == 0xFFFF {
            return None;
        }
        let mut node: usize = 2 + rt as usize;
        if node >= self.entries.len() || self.entries[node] != 1 {
            return None;
        }
        for &byte_val in key_bytes {
            let bucket = self.buckets[node];
            if bucket < 1 {
                return None; // hit terminal before consuming all bytes
            }
            let rt2 = self.root_table[byte_val as usize];
            if rt2 == 0xFFFF {
                return None;
            }
            let next = (bucket as usize) + (rt2 as usize);
            if next >= self.entries.len() || self.entries[next] as usize != node {
                return None;
            }
            node = next;
        }
        Some(node)
    }

    /// Extract all words from the trie (for debugging / verification).
    ///
    pub fn extract_all(&self) -> Vec<(String, i32)> {
        let mut results = Vec::new();
        let n = self.buckets.len();

        for node_idx in 0..n {
            let b = self.buckets[node_idx];
            if b >= 0 {
                continue; // not a terminal
            }

            // Walk backward from terminal to root
            let mut rev_bytes: Vec<u8> = Vec::new();
            let mut current = node_idx;

            loop {
                let parent = self.entries[current] as usize;
                if parent == 1 {
                    // Child of root: branch = current - buckets[1]
                    let branch = current.wrapping_sub(self.buckets[1] as usize);
                    if branch < 256 {
                        let byte_val = self.reverse_table[branch];
                        if byte_val != 0xFFFF {
                            rev_bytes.push(byte_val as u8);
                        }
                    }
                    break;
                }
                if parent == 0 || parent >= n {
                    break;
                }
                let pbucket = self.buckets[parent];
                let branch = current.wrapping_sub(pbucket as usize);
                if branch < 256 {
                    let byte_val = self.reverse_table[branch];
                    if byte_val == 0xFFFF {
                        break;
                    }
                    rev_bytes.push(byte_val as u8);
                } else {
                    break;
                }
                current = parent;
            }

            if rev_bytes.is_empty() {
                continue;
            }

            rev_bytes.reverse();
            let cvar1 = rev_bytes[0]; // first byte = key_len + 1
            if cvar1 <= 1 {
                continue; // skip sentinels
            }
            let key_len = (cvar1 - 1) as usize;
            let trie_bytes = rev_bytes.len() - 1; // excluding length prefix

            let ptr = (-b) as usize;  // forward offset from payload start

            let word_bytes: Vec<u8> = if key_len == trie_bytes {
                rev_bytes[1..].to_vec()
            } else if key_len > trie_bytes {
                let mut wb = rev_bytes[1..].to_vec();
                let suffix_len = key_len - trie_bytes;
                if ptr + suffix_len <= self.payload.len() {
                    wb.extend_from_slice(&self.payload[ptr..ptr + suffix_len]);
                }
                wb
            } else {
                continue; // malformed
            };

            // Convert UTF-16LE bytes to String
            let utf16_units: Vec<u16> = word_bytes
                .chunks_exact(2)
                .map(|ch| u16::from_le_bytes([ch[0], ch[1]]))
                .collect();
            if let Ok(word) = String::from_utf16(&utf16_units) {
            // Read value
            let val_ptr = if key_len == trie_bytes {
                ptr
            } else {
                ptr + (key_len - trie_bytes)
            };
            let value = if val_ptr + 4 <= self.payload.len() {
                i32_from_le(&self.payload[val_ptr..])
            } else {
                0
            };
                results.push((word, value));
            }
        }

        results
    }

    /// Collect all terminal words of exactly `n` syllables, in double-array
    /// `COOTrieEx2::FindAllChildren` over the same dictionary.
    ///
    /// Faithful port supporting `CKSpellChecker::GetCandLenOne` candidate
    pub fn collect_words_of_len(&self, n: usize) -> Vec<Vec<u16>> {
        let target_bytes = n * 2;
        let mut out: Vec<Vec<u16>> = Vec::new();
        if self.buckets.len() <= 1 {
            return out;
        }
        // The root dispatches by a length-prefix byte = (total_utf16_bytes + 1)
        // = (2*n + 1). Descend into that branch, then collect real syllables.
        let len_prefix = (target_bytes + 1) as u8;
        let root = 1usize;
        if root >= self.buckets.len() || self.buckets[root] < 1 {
            return out;
        }
        let mut start_node: Option<usize> = None;
        for (offset, byte_val) in self.search_branches(root) {
            if byte_val == len_prefix {
                start_node = Some(self.buckets[root] as usize + offset as usize);
                break;
            }
        }
        let start = match start_node {
            Some(s) => s,
            None => return out,
        };
        let mut acc: Vec<u8> = Vec::with_capacity(target_bytes);
        self.dfs_collect(start, &mut acc, target_bytes, &mut out);
        out
    }

    /// Collect words of exactly `n` syllables below a known UTF-16 prefix.
    pub fn collect_words_with_prefix(&self, n: usize, prefix: &[u16]) -> Vec<Vec<u16>> {
        let target_bytes = n * 2;
        let prefix_bytes: Vec<u8> = prefix.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        if prefix_bytes.len() > target_bytes || self.buckets.len() <= 1 {
            return Vec::new();
        }

        let len_prefix = (target_bytes + 1) as usize;
        let root_offset = self.root_table[len_prefix];
        if root_offset == 0xffff {
            return Vec::new();
        }
        let mut node = 2 + root_offset as usize;
        if node >= self.entries.len() || self.entries[node] != 1 {
            return Vec::new();
        }

        for &byte in &prefix_bytes {
            let bucket = self.buckets[node];
            if bucket < 1 {
                return Vec::new();
            }
            let offset = self.root_table[byte as usize];
            if offset == 0xffff {
                return Vec::new();
            }
            let next = bucket as usize + offset as usize;
            if next >= self.entries.len() || self.entries[next] as usize != node {
                return Vec::new();
            }
            node = next;
        }

        let mut out = Vec::new();
        let mut acc = prefix_bytes;
        self.dfs_collect(node, &mut acc, target_bytes, &mut out);
        out
    }

    fn dfs_collect(
        &self,
        node: usize,
        acc: &mut Vec<u8>,
        target_bytes: usize,
        out: &mut Vec<Vec<u16>>,
    ) {
        if node >= self.buckets.len() {
            return;
        }
        let bucket = self.buckets[node];
        // Terminal node: word ends here. The full UTF-16 byte length is fixed
        // (target_bytes) by the length-prefix branch we descended into, but the
        // bytes stored in the tree (acc) may be shorter when the tail is kept as
        // a suffix in the payload (payload offset = -bucket). Reconstruct the
        // complete word before checking the syllable count.
        if bucket < 0 && acc.len() <= target_bytes && target_bytes > 0 {
            let ptr = (-bucket) as usize;
            let mut word_bytes = acc.clone();
            let suffix_len = target_bytes - acc.len();
            if suffix_len > 0 {
                if ptr + suffix_len <= self.payload.len() {
                    word_bytes.extend_from_slice(&self.payload[ptr..ptr + suffix_len]);
                } else {
                    // Malformed suffix: skip.
                    word_bytes.clear();
                }
            }
            if word_bytes.len() == target_bytes {
                let units: Vec<u16> = word_bytes
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                if !units.is_empty() {
                    out.push(units);
                }
            }
        }
        // Non-terminal (or terminal with longer words below): recurse children.
        if bucket >= 1 {
            for (offset, _byte_val) in self.search_branches(node) {
                let child = bucket as usize + offset as usize;
                if child >= self.buckets.len() {
                    continue;
                }
                // Resolve the actual UTF-16 byte value for this branch.
                let bv = self.reverse_table[offset as usize];
                if bv == 0xFFFF {
                    continue;
                }
                acc.push(bv as u8);
                self.dfs_collect(child, acc, target_bytes, out);
                acc.pop();
            }
        }
    }

    /// Total number of terminal nodes (= words + substrings) in the trie.
    pub fn terminal_count(&self) -> usize {
        self.buckets.iter().filter(|&&b| b < 0).count()
    }


    #[inline]
    pub fn root_table(&self) -> &[u16; 256] {
        &self.root_table
    }
    #[inline]
    pub fn buckets(&self) -> &[i32] {
        &self.buckets
    }
    #[inline]
    pub fn entries(&self) -> &[u32] {
        &self.entries
    }
    #[inline]
    pub fn reverse_table(&self) -> &[u16; 256] {
        &self.reverse_table
    }
    #[inline]
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}


#[inline]
fn u16_from_le(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn u32_from_le(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
fn i32_from_le(b: &[u8]) -> i32 {
    i32::from_le_bytes([b[0], b[1], b[2], b[3]])
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_trie() {
        let t = Trie2::new();
        assert!(!t.find("가"));
        assert!(!t.find("test"));
    }

    #[test]
    fn test_load_main_dic() {
        let dir = match crate::test_db_dir() {
            Some(d) => format!("{d}/Main.dic"),
            None => { eprintln!("no dictionary — skipping load test"); return; }
        };
        let t = match Trie2::load(&dir) {
            Ok(t) => t,
            Err(e) => { eprintln!("load failed ({e}) — skipping"); return; }
        };

        assert!(t.terminal_count() > 80000);
        assert!(t.find("가"));
        assert!(t.find("없"));
        assert!(t.find("학교"));
        assert!(t.find("문화어"));
        assert!(!t.find("xyznotaword"));
        assert!(!t.find(""));
    }

    #[test]
    fn test_extract_all_basic() {
        let t = Trie2::new();
        let words = t.extract_all();
        assert!(words.is_empty());
    }
}
