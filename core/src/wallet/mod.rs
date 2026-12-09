//! BIP-39 English wallet mnemonic generation, NFKD input normalization,
//! strict wordlist and SHA-256 checksum validation, and Levenshtein typo suggestions.

use rand_core::TryCryptoRng;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::{CoreError, CoreResult};

/// Supported BIP-39 mnemonic word counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WordCount {
    /// 12-word mnemonic (128-bit / 16-byte entropy).
    W12,
    /// 15-word mnemonic (160-bit / 20-byte entropy).
    W15,
    /// 18-word mnemonic (192-bit / 24-byte entropy).
    W18,
    /// 21-word mnemonic (224-bit / 28-byte entropy).
    W21,
    /// 24-word mnemonic (256-bit / 32-byte entropy).
    W24,
}

impl WordCount {
    /// Canonical BIP-39 entropy byte length for this word count.
    #[must_use]
    pub const fn entropy_bytes(self) -> usize {
        match self {
            Self::W12 => 16,
            Self::W15 => 20,
            Self::W18 => 24,
            Self::W21 => 28,
            Self::W24 => 32,
        }
    }

    /// Number of BIP-39 mnemonic words for this variant.
    #[must_use]
    pub const fn word_count(self) -> usize {
        match self {
            Self::W12 => 12,
            Self::W15 => 15,
            Self::W18 => 18,
            Self::W21 => 21,
            Self::W24 => 24,
        }
    }

    /// Parse a numeric word count (`12 | 15 | 18 | 21 | 24`).
    #[must_use]
    pub const fn from_word_count(words: usize) -> Option<Self> {
        match words {
            12 => Some(Self::W12),
            15 => Some(Self::W15),
            18 => Some(Self::W18),
            21 => Some(Self::W21),
            24 => Some(Self::W24),
            _ => None,
        }
    }

    /// Parse a canonical entropy byte length (`16 | 20 | 24 | 28 | 32`).
    #[must_use]
    pub const fn from_entropy_len(len: usize) -> Option<Self> {
        match len {
            16 => Some(Self::W12),
            20 => Some(Self::W15),
            24 => Some(Self::W18),
            28 => Some(Self::W21),
            32 => Some(Self::W24),
            _ => None,
        }
    }
}

/// Returns `true` iff `len` is a valid canonical BIP-39 entropy byte length (`16 | 20 | 24 | 28 | 32`).
#[must_use]
pub const fn is_valid_entropy_len(len: usize) -> bool {
    WordCount::from_entropy_len(len).is_some()
}

/// Returns the canonical 2048-word BIP-39 English wordlist.
#[must_use]
pub fn english_wordlist() -> &'static [&'static str; 2048] {
    bip39::Language::English.word_list()
}

/// Returns `true` iff `word` is an exact lowercase word in the BIP-39 English wordlist.
#[must_use]
pub fn is_valid_english_word(word: &str) -> bool {
    bip39::Language::English.find_word(word).is_some()
}

/// Converts a `bip39::Error` into [`CoreError::InvalidMnemonic`] without ever including
/// secret mnemonic words or entropy bytes in the diagnostic string.
fn map_bip39_error(err: bip39::Error) -> CoreError {
    match err {
        bip39::Error::BadWordCount(count) => CoreError::InvalidMnemonic(format!(
            "invalid word count {count}; expected 12, 15, 18, 21, or 24 words"
        )),
        bip39::Error::UnknownWord(index) => CoreError::InvalidMnemonic(format!(
            "word #{} is not in the BIP-39 English wordlist",
            index + 1
        )),
        bip39::Error::BadEntropyBitCount(bits) => CoreError::InvalidMnemonic(format!(
            "invalid BIP-39 entropy length ({bits} bits); expected 128, 160, 192, 224, or 256 bits"
        )),
        bip39::Error::InvalidChecksum => {
            CoreError::InvalidMnemonic("BIP-39 checksum validation failed".into())
        }
        bip39::Error::AmbiguousLanguages(_) => {
            CoreError::InvalidMnemonic("unsupported or ambiguous BIP-39 language".into())
        }
    }
}

/// Generates canonical BIP-39 entropy bytes for `words` using the caller-supplied CSPRNG.
pub fn generate_entropy(
    words: WordCount,
    rng: &mut (impl TryCryptoRng + ?Sized),
) -> CoreResult<Zeroizing<Vec<u8>>> {
    let mut entropy = Zeroizing::new(vec![0u8; words.entropy_bytes()]);
    rng.try_fill_bytes(&mut entropy).map_err(|e| {
        CoreError::CryptoError(format!(
            "CSPRNG failed while generating BIP-39 entropy: {e}"
        ))
    })?;
    Ok(entropy)
}

/// Converts canonical BIP-39 entropy (`16 | 20 | 24 | 28 | 32` bytes) into a lowercase
/// space-separated BIP-39 English mnemonic wrapped in [`Zeroizing`].
pub fn entropy_to_mnemonic(entropy: &[u8]) -> CoreResult<Zeroizing<String>> {
    if !is_valid_entropy_len(entropy.len()) {
        return Err(CoreError::InvalidMnemonic(format!(
            "invalid BIP-39 entropy length ({} bytes); expected 16, 20, 24, 28, or 32 bytes",
            entropy.len()
        )));
    }

    let mnemonic = bip39::Mnemonic::from_entropy_in(bip39::Language::English, entropy)
        .map_err(map_bip39_error)?;

    let mut phrase = Zeroizing::new(String::with_capacity(mnemonic.word_count() * 9));
    for (i, word) in mnemonic.words().enumerate() {
        if i > 0 {
            phrase.push(' ');
        }
        phrase.push_str(word);
    }

    Ok(phrase)
}

/// Normalizes a user-supplied BIP-39 English mnemonic (Unicode NFKD, lowercase, split on
/// Unicode whitespace), validates every word against the English wordlist and verifies the
/// SHA-256 checksum, returning the canonical entropy bytes wrapped in [`Zeroizing`].
pub fn parse_and_validate_mnemonic(input: &str) -> CoreResult<Zeroizing<Vec<u8>>> {
    let mut nfkd_lower = Zeroizing::new(String::with_capacity(input.len()));
    for ch in input.nfkd() {
        for lower in ch.to_lowercase() {
            nfkd_lower.push(lower);
        }
    }

    let mut normalized = Zeroizing::new(String::with_capacity(nfkd_lower.len()));
    for (i, word) in nfkd_lower.split_whitespace().enumerate() {
        if i > 0 {
            normalized.push(' ');
        }
        normalized.push_str(word);
    }

    let mnemonic = bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &normalized)
        .map_err(map_bip39_error)?;

    let (mut entropy_arr, entropy_len) = mnemonic.to_entropy_array();
    let entropy = Zeroizing::new(entropy_arr[..entropy_len].to_vec());
    entropy_arr.zeroize();

    Ok(entropy)
}

/// Computes the Levenshtein edit distance between a Unicode scalar slice `a` and an ASCII
/// BIP-39 candidate word `b`, reusing caller-supplied scratch rows.
fn levenshtein_distance(a: &[u32], b: &str, prev: &mut Vec<usize>, curr: &mut Vec<usize>) -> usize {
    let n = b.len();
    prev.clear();
    prev.extend(0..=n);
    curr.resize(n + 1, 0);

    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bb) in b.as_bytes().iter().enumerate() {
            let cost = usize::from(ca != u32::from(bb));
            let deletion = prev[j + 1] + 1;
            let insertion = curr[j] + 1;
            let substitution = prev[j] + cost;
            curr[j + 1] = deletion.min(insertion).min(substitution);
        }
        core::mem::swap(prev, curr);
    }

    prev[n]
}

/// Returns up to `max_suggestions` closest BIP-39 English words to `word` ordered by
/// Levenshtein edit distance ascending (breaking ties deterministically in wordlist order).
#[must_use]
pub fn suggest_words(word: &str, max_suggestions: usize) -> Vec<&'static str> {
    if max_suggestions == 0 {
        return Vec::new();
    }

    let mut normalized = Zeroizing::new(String::with_capacity(word.len()));
    for ch in word.nfkd() {
        for lower in ch.to_lowercase() {
            normalized.push(lower);
        }
    }
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let query_scalars = Zeroizing::new(trimmed.chars().map(|c| c as u32).collect::<Vec<u32>>());
    let wordlist = english_wordlist();
    let limit = max_suggestions.min(wordlist.len());

    let mut prev = Vec::with_capacity(16);
    let mut curr = Vec::with_capacity(16);
    let mut scored: Vec<(usize, usize, &'static str)> = Vec::with_capacity(wordlist.len());

    for (idx, &candidate) in wordlist.iter().enumerate() {
        let dist = levenshtein_distance(&query_scalars, candidate, &mut prev, &mut curr);
        scored.push((dist, idx, candidate));
    }

    scored.sort_unstable_by_key(|&(dist, idx, _)| (dist, idx));
    scored.into_iter().take(limit).map(|(_, _, w)| w).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CoreError;
    use rand_core::{Infallible, TryRng};

    struct DeterministicTestRng {
        xof: blake3::OutputReader,
    }

    impl DeterministicTestRng {
        fn from_seed(seed: &[u8]) -> Self {
            let mut hasher = blake3::Hasher::new();
            hasher.update(seed);
            Self {
                xof: hasher.finalize_xof(),
            }
        }
    }

    impl TryRng for DeterministicTestRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            let mut buf = [0u8; 4];
            self.xof.fill(&mut buf);
            Ok(u32::from_le_bytes(buf))
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            let mut buf = [0u8; 8];
            self.xof.fill(&mut buf);
            Ok(u64::from_le_bytes(buf))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            self.xof.fill(dst);
            Ok(())
        }
    }

    impl TryCryptoRng for DeterministicTestRng {}

    #[derive(Debug)]
    struct FailingRngError;

    impl core::fmt::Display for FailingRngError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("simulated CSPRNG failure")
        }
    }

    impl std::error::Error for FailingRngError {}

    struct FailingRng;

    impl TryRng for FailingRng {
        type Error = FailingRngError;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(FailingRngError)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(FailingRngError)
        }

        fn try_fill_bytes(&mut self, _dst: &mut [u8]) -> Result<(), Self::Error> {
            Err(FailingRngError)
        }
    }

    impl TryCryptoRng for FailingRng {}

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_bip39_official_vectors() {
        // Official BIP-39 12-word all-zero entropy vector.
        let ent12_zero = [0x00u8; 16];
        let expected12_zero = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let mnemonic12 = entropy_to_mnemonic(&ent12_zero).expect("12-word zero vector");
        assert_eq!(mnemonic12.as_str(), expected12_zero);
        let parsed12 = parse_and_validate_mnemonic(expected12_zero).expect("parse 12-word zero");
        assert_eq!(parsed12.as_slice(), &ent12_zero);

        // Official BIP-39 12-word 0x7f vector.
        let ent12_7f = [0x7fu8; 16];
        let expected12_7f =
            "legal winner thank year wave sausage worth useful legal winner thank yellow";
        assert_eq!(
            entropy_to_mnemonic(&ent12_7f)
                .expect("12-word 0x7f")
                .as_str(),
            expected12_7f
        );
        assert_eq!(
            parse_and_validate_mnemonic(expected12_7f)
                .expect("parse 12-word 0x7f")
                .as_slice(),
            &ent12_7f
        );

        // Official BIP-39 24-word all-zero entropy vector.
        let ent24_zero = [0x00u8; 32];
        let expected24_zero = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
        let mnemonic24 = entropy_to_mnemonic(&ent24_zero).expect("24-word zero vector");
        assert_eq!(mnemonic24.as_str(), expected24_zero);
        let parsed24 = parse_and_validate_mnemonic(expected24_zero).expect("parse 24-word zero");
        assert_eq!(parsed24.as_slice(), &ent24_zero);

        // Official BIP-39 24-word 0xff entropy vector.
        let ent24_ff = [0xffu8; 32];
        let expected24_ff = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote";
        assert_eq!(
            entropy_to_mnemonic(&ent24_ff)
                .expect("24-word 0xff")
                .as_str(),
            expected24_ff
        );
        assert_eq!(
            parse_and_validate_mnemonic(expected24_ff)
                .expect("parse 24-word 0xff")
                .as_slice(),
            &ent24_ff
        );

        // Bad checksum rejected with CoreError::InvalidMnemonic and zero word leakage.
        let bad_checksum = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        let err = parse_and_validate_mnemonic(bad_checksum).expect_err("bad checksum must fail");
        assert!(matches!(err, CoreError::InvalidMnemonic(_)));
        assert!(!err.to_string().contains("abandon"));

        // Unknown word rejected without leaking the secret word itself.
        let bad_word = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon notawordxyz";
        let err = parse_and_validate_mnemonic(bad_word).expect_err("unknown word must fail");
        assert!(matches!(err, CoreError::InvalidMnemonic(_)));
        assert!(!err.to_string().contains("notawordxyz"));

        // Invalid entropy lengths rejected.
        for bad_len in [0usize, 15, 17, 23, 31, 33, 64] {
            let err = entropy_to_mnemonic(&vec![0u8; bad_len]).expect_err("bad entropy len");
            assert!(matches!(err, CoreError::InvalidMnemonic(_)));
        }

        // Invalid word counts rejected.
        for bad_phrase in ["", "abandon", "abandon abandon abandon"] {
            let err = parse_and_validate_mnemonic(bad_phrase).expect_err("bad word count");
            assert!(matches!(err, CoreError::InvalidMnemonic(_)));
        }
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_wallet_nfkd_whitespace_normalization() {
        // Uppercase, full-width ASCII (NFKD decomposes to ASCII), tabs, newlines,
        // multiple spaces, and ideographic space U+3000.
        let messy = "\n\t  ＡＢＡＮＤＯＮ\u{3000}Abandon   ABANDON\tabandon\r\n  abandon abandon\u{00A0}abandon  abandon abandon abandon abandon\tABOUT  \n";
        let entropy =
            parse_and_validate_mnemonic(messy).expect("messy NFKD mnemonic must validate");
        assert_eq!(entropy.as_slice(), &[0x00u8; 16]);

        // Levenshtein typo suggestions.
        let suggestions = suggest_words("abandn", 3);
        assert_eq!(suggestions.len(), 3);
        assert_eq!(suggestions[0], "abandon");

        // Case-insensitive and NFKD-normalized suggestion input.
        let upper_suggestions = suggest_words("  ＡＢＡＮＤＮ ", 3);
        assert_eq!(upper_suggestions[0], "abandon");

        // Exact match ranks first.
        assert_eq!(suggest_words("ability", 2)[0], "ability");

        // Edge cases.
        assert!(suggest_words("abandn", 0).is_empty());
        assert!(suggest_words("   ", 3).is_empty());

        // Wordlist helpers.
        assert_eq!(english_wordlist().len(), 2048);
        assert!(is_valid_english_word("abandon"));
        assert!(!is_valid_english_word("abandn"));
    }

    #[test]
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    fn test_generate_entropy_all_word_counts_and_rng_error() {
        let mut rng = DeterministicTestRng::from_seed(b"wallet-generate-entropy-seed");
        for wc in [
            WordCount::W12,
            WordCount::W15,
            WordCount::W18,
            WordCount::W21,
            WordCount::W24,
        ] {
            assert_eq!(WordCount::from_word_count(wc.word_count()), Some(wc));
            assert_eq!(WordCount::from_entropy_len(wc.entropy_bytes()), Some(wc));
            let entropy = generate_entropy(wc, &mut rng).expect("generate entropy");
            assert_eq!(entropy.len(), wc.entropy_bytes());
            let phrase = entropy_to_mnemonic(&entropy).expect("entropy to mnemonic");
            assert_eq!(phrase.split_whitespace().count(), wc.word_count());
            let roundtrip = parse_and_validate_mnemonic(&phrase).expect("parse roundtrip");
            assert_eq!(roundtrip.as_slice(), entropy.as_slice());
        }

        let err = generate_entropy(WordCount::W24, &mut FailingRng)
            .expect_err("failing CSPRNG must propagate error");
        assert!(matches!(err, CoreError::CryptoError(_)));
    }
}
