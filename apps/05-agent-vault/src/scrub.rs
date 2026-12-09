//! Exact streaming secret scrubber (spec "Scrubber").
//!
//! A [`Scrubber`] is compiled once from every vault secret: each value is
//! expanded into its derived encodings ([`derive_patterns`]), patterns are
//! deduplicated (lexically first secret name wins) and loaded into an
//! Aho-Corasick automaton. Matches are replaced by `[REDACTED:<secret-name>]`.
//!
//! [`ScrubStream`] applies the spec's bounded-carry matcher: per chunk it first
//! computes `hold` (the start of the longest suffix of `carry || chunk` that is
//! a proper prefix of some pattern), commits only output strictly before
//! `hold`, and tracks `suppressed_carry` for a redaction that straddles `hold`.
//! Overlapping matches are resolved leftmost-longest (start ascending, then
//! length descending) and any later match strictly overlapping the previously
//! kept one (`next.S < cur.E`) is absorbed by it, so the output is byte-for-byte
//! identical to [`Scrubber::scrub_all`] under any chunking.
//!
//! Secret-derived bytes live only in `Zeroizing` buffers sized up front (no
//! reallocation leaves unwiped copies behind); the automaton's node table,
//! whose edge labels are pattern bytes, is a `Zeroizing<Vec<_>>` wiped on drop.

use std::fmt;
use std::sync::Arc;

use zeroize::{DefaultIsZeroes, Zeroizing};

/// Derived patterns shorter than this are dropped (spec "Scrubber" rules).
pub const MIN_DERIVED_PATTERN_LEN: usize = 6;

const TAG_OPEN: &[u8] = b"[REDACTED:";
const TAG_CLOSE: &[u8] = b"]";

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Upper bound on automaton nodes so every index fits in `u32` (node 0 is the
/// root). Unreachable for real vaults: 16 MiB of secrets expand to well under
/// 2^30 pattern bytes.
const MAX_NODES: usize = u32::MAX as usize;

/// One automaton node. For every link field `0` means "none": node 0 is the
/// root, which is never a child, never terminal and never a dictionary link
/// (as a `fail` target `0` is simply the root).
#[derive(Clone, Copy, Default)]
struct Node {
    /// First child (children are kept in ascending `label` order).
    first_child: u32,
    /// Next sibling under the same parent.
    next_sibling: u32,
    /// Aho-Corasick failure link.
    fail: u32,
    /// Nearest terminal node on the failure chain (excluding self).
    dict: u32,
    /// Pattern id + 1 when this node ends a pattern.
    out: u32,
    /// Depth in the trie (= length of the prefix this node spells).
    depth: u32,
    /// Edge label from the parent (a pattern byte).
    label: u8,
}

impl DefaultIsZeroes for Node {}

/// A complete pattern occurrence `buf[start..end]`.
#[derive(Clone, Copy)]
struct Match {
    start: usize,
    end: usize,
    pid: u32,
}

/// A redaction interval; `pid == u32::MAX` marks the suppressed-carry seed.
#[derive(Clone, Copy)]
struct Interval {
    start: usize,
    end: usize,
    pid: u32,
    already_emitted: bool,
}

/// One piece of committed output.
enum Seg {
    Copy(usize, usize),
    Tag(u32),
}

/// Compiled, immutable secret pattern table.
pub struct Scrubber {
    /// Secret names in lexical order (not secret).
    names: Vec<String>,
    /// Per pattern id: index into `names`.
    pattern_name: Vec<u32>,
    /// Automaton nodes; labels are secret bytes, wiped on drop.
    nodes: Zeroizing<Vec<Node>>,
    /// Dense root transitions (256 entries, or empty for an empty scrubber).
    root: Zeroizing<Vec<u32>>,
    max_pattern_len: usize,
}

impl fmt::Debug for Scrubber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scrubber")
            .field("secrets", &self.names.len())
            .field("patterns", &self.pattern_name.len())
            .field("max_pattern_len", &self.max_pattern_len)
            .finish_non_exhaustive()
    }
}

impl Scrubber {
    /// A scrubber with no patterns: a zero-allocation pass-through.
    pub fn empty() -> Self {
        Self {
            names: Vec::new(),
            pattern_name: Vec::new(),
            nodes: Zeroizing::new(Vec::new()),
            root: Zeroizing::new(Vec::new()),
            max_pattern_len: 0,
        }
    }

    /// Compiles `(name, value)` secrets. When several secrets derive the same
    /// pattern, the lexically first name owns it.
    pub fn build(secrets: &[(&str, &[u8])]) -> Self {
        let mut order: Vec<usize> = (0..secrets.len()).collect();
        order.sort_by(|&a, &b| secrets[a].0.cmp(secrets[b].0).then(a.cmp(&b)));

        let mut names = Vec::with_capacity(order.len());
        let mut entries: Vec<(Zeroizing<Vec<u8>>, u32)> = Vec::new();
        for (rank, &i) in order.iter().enumerate() {
            let (name, value) = secrets[i];
            names.push(name.to_owned());
            let rank = rank as u32;
            entries.extend(derive_patterns(value).into_iter().map(|p| (p, rank)));
        }
        // Sort by pattern bytes, then name rank; the first of each run wins.
        entries.sort_by(|a, b| a.0[..].cmp(&b.0[..]).then(a.1.cmp(&b.1)));
        entries.dedup_by(|later, earlier| later.0[..] == earlier.0[..]);

        // Keep the node count within `u32` (see `MAX_NODES`).
        let mut total = 1usize;
        let keep = entries
            .iter()
            .take_while(|(p, _)| match total.checked_add(p.len()) {
                Some(t) if t <= MAX_NODES => {
                    total = t;
                    true
                }
                _ => false,
            })
            .count();
        entries.truncate(keep);
        if entries.is_empty() {
            return Self::empty();
        }

        // Exact capacity: the node table never reallocates, so no unwiped
        // copy of the labels is left behind.
        let mut nodes: Zeroizing<Vec<Node>> = Zeroizing::new(Vec::with_capacity(total));
        nodes.push(Node::default());
        let mut root: Zeroizing<Vec<u32>> = Zeroizing::new(vec![0u32; 256]);
        let mut pattern_name = Vec::with_capacity(entries.len());
        let mut max_pattern_len = 0;
        for (pid, (pat, rank)) in entries.iter().enumerate() {
            let mut cur = 0u32;
            for (d, &b) in pat.iter().enumerate() {
                cur = child_or_insert(&mut nodes, &mut root, cur, b, (d + 1) as u32);
            }
            nodes[cur as usize].out = pid as u32 + 1;
            pattern_name.push(*rank);
            max_pattern_len = max_pattern_len.max(pat.len());
        }
        debug_assert!(nodes.len() <= total);
        drop(entries);

        // Breadth-first failure and dictionary links.
        let mut queue: Vec<u32> = Vec::with_capacity(nodes.len());
        queue.extend(root.iter().copied().filter(|&c| c != 0));
        let mut head = 0;
        while let Some(&u) = queue.get(head) {
            head += 1;
            let mut c = nodes[u as usize].first_child;
            while c != 0 {
                let f = goto(
                    &nodes,
                    &root,
                    nodes[u as usize].fail,
                    nodes[c as usize].label,
                );
                let fnode = nodes[f as usize];
                let child = &mut nodes[c as usize];
                child.fail = f;
                child.dict = if fnode.out != 0 { f } else { fnode.dict };
                queue.push(c);
                c = child.next_sibling;
            }
        }

        Self {
            names,
            pattern_name,
            nodes,
            root,
            max_pattern_len,
        }
    }

    /// True when there are no patterns (pure pass-through).
    pub fn is_empty(&self) -> bool {
        self.pattern_name.is_empty()
    }

    /// Length of the longest pattern (0 when empty).
    pub fn max_pattern_len(&self) -> usize {
        self.max_pattern_len
    }

    /// Number of distinct patterns after deduplication.
    pub fn pattern_count(&self) -> usize {
        self.pattern_name.len()
    }

    /// Starts a streaming scrub sharing this pattern table.
    pub fn stream(self: &Arc<Self>) -> ScrubStream {
        ScrubStream {
            scrubber: Arc::clone(self),
            carry: Zeroizing::new(Vec::new()),
            suppressed_carry: 0,
            redactions: 0,
        }
    }

    /// Scrubs a complete input in one shot, returning the output and the
    /// number of redaction tags emitted.
    pub fn scrub_all(&self, input: &[u8]) -> (Zeroizing<Vec<u8>>, u64) {
        if self.is_empty() {
            return (Zeroizing::new(input.to_vec()), 0);
        }
        let mut matches = Vec::new();
        self.scan(input, &mut matches);
        let (out, _, n) = self.emit(input, &mut matches, 0, input.len());
        (out, n)
    }

    /// Scrubs a message (daemon errors, audit `argv`). Output is converted
    /// lossily in case a non-UTF-8 secret matched inside a character.
    pub fn scrub_str(&self, s: &str) -> String {
        if self.is_empty() {
            return s.to_owned();
        }
        let (out, _) = self.scrub_all(s.as_bytes());
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Runs the automaton over `buf`, appending every complete match, and
    /// returns `hold`: the start of the longest suffix of `buf` that is a
    /// non-empty proper prefix of some pattern (`buf.len()` if none).
    fn scan(&self, buf: &[u8], matches: &mut Vec<Match>) -> usize {
        let nodes = &self.nodes[..];
        let mut s = 0u32;
        for (i, &b) in buf.iter().enumerate() {
            s = goto(nodes, &self.root, s, b);
            let node = nodes[s as usize];
            let mut t = if node.out != 0 { s } else { node.dict };
            while t != 0 {
                let tn = nodes[t as usize];
                matches.push(Match {
                    start: i + 1 - tn.depth as usize,
                    end: i + 1,
                    pid: tn.out - 1,
                });
                t = tn.dict;
            }
        }
        // The state spells the longest suffix of `buf` that is a trie node; the
        // failure chain lists all shorter ones. A node is a proper prefix of
        // some pattern iff it has a child.
        while s != 0 && nodes[s as usize].first_child == 0 {
            s = nodes[s as usize].fail;
        }
        buf.len() - nodes[s as usize].depth as usize
    }

    /// Spec steps 3–5: resolves overlaps and emits output strictly before
    /// `hold`. Returns `(out, next_suppressed, redactions)`.
    fn emit(
        &self,
        buf: &[u8],
        matches: &mut [Match],
        suppressed: usize,
        hold: usize,
    ) -> (Zeroizing<Vec<u8>>, usize, u64) {
        // Leftmost-longest order.
        matches.sort_unstable_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
        let mut kept: Vec<Interval> = Vec::with_capacity(matches.len() + 1);
        if suppressed > 0 {
            kept.push(Interval {
                start: 0,
                end: suppressed,
                pid: u32::MAX,
                already_emitted: true,
            });
        }
        for m in matches.iter() {
            // Strict overlap only (`next.S < cur.E`): merge by extending `cur.end`,
            // preserving earliest start, first-matching secret name, and `already_emitted`.
            // Adjacent matches (`next.S == cur.E`) get their own redaction tag.
            if let Some(cur) = kept.last_mut() {
                if m.start < cur.end {
                    cur.end = cur.end.max(m.end);
                    continue;
                }
            }
            kept.push(Interval {
                start: m.start,
                end: m.end,
                pid: m.pid,
                already_emitted: false,
            });
        }

        let mut segs: Vec<Seg> = Vec::with_capacity(kept.len() * 2 + 1);
        let mut pos = suppressed.min(hold);
        let mut next_suppressed = suppressed.saturating_sub(hold);
        let mut redactions = 0u64;
        for iv in &kept {
            if iv.start >= hold {
                break;
            }
            if iv.start > pos {
                segs.push(Seg::Copy(pos, iv.start));
            }
            if !iv.already_emitted {
                segs.push(Seg::Tag(iv.pid));
                redactions += 1;
            }
            if iv.end <= hold {
                pos = iv.end;
            } else {
                pos = hold;
                next_suppressed = next_suppressed.max(iv.end - hold);
                break;
            }
        }
        if pos < hold {
            segs.push(Seg::Copy(pos, hold));
        }

        // Exact-size output: no reallocation of `out`.
        let len: usize = segs
            .iter()
            .map(|seg| match *seg {
                Seg::Copy(a, b) => b - a,
                Seg::Tag(pid) => TAG_OPEN.len() + self.name(pid).len() + TAG_CLOSE.len(),
            })
            .sum();
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        for seg in &segs {
            match *seg {
                Seg::Copy(a, b) => out.extend_from_slice(&buf[a..b]),
                Seg::Tag(pid) => {
                    out.extend_from_slice(TAG_OPEN);
                    out.extend_from_slice(self.name(pid).as_bytes());
                    out.extend_from_slice(TAG_CLOSE);
                }
            }
        }
        (out, next_suppressed, redactions)
    }

    fn name(&self, pid: u32) -> &str {
        &self.names[self.pattern_name[pid as usize] as usize]
    }
}

/// Returns the child of `parent` labelled `b`, inserting it if absent.
/// Patterns are inserted in sorted order, so children stay label-ascending.
fn child_or_insert(nodes: &mut Vec<Node>, root: &mut [u32], parent: u32, b: u8, depth: u32) -> u32 {
    let new = Node {
        label: b,
        depth,
        ..Node::default()
    };
    if parent == 0 {
        let c = root[usize::from(b)];
        if c != 0 {
            return c;
        }
        let id = nodes.len() as u32;
        nodes.push(new);
        root[usize::from(b)] = id;
        return id;
    }
    let mut prev = 0u32;
    let mut c = nodes[parent as usize].first_child;
    while c != 0 {
        if nodes[c as usize].label == b {
            return c;
        }
        debug_assert!(nodes[c as usize].label < b);
        prev = c;
        c = nodes[c as usize].next_sibling;
    }
    let id = nodes.len() as u32;
    nodes.push(new);
    if prev == 0 {
        nodes[parent as usize].first_child = id;
    } else {
        nodes[prev as usize].next_sibling = id;
    }
    id
}

/// Aho-Corasick transition from state `s` on byte `b`.
#[inline]
fn goto(nodes: &[Node], root: &[u32], mut s: u32, b: u8) -> u32 {
    loop {
        if s == 0 {
            return root[usize::from(b)];
        }
        let mut c = nodes[s as usize].first_child;
        while c != 0 {
            let n = &nodes[c as usize];
            if n.label == b {
                return c;
            }
            if n.label > b {
                break;
            }
            c = n.next_sibling;
        }
        s = nodes[s as usize].fail;
    }
}

/// Incremental scrubber over one output stream.
///
/// Invariants: `carry.len() < max_pattern_len` and
/// `suppressed_carry <= carry.len()`.
pub struct ScrubStream {
    scrubber: Arc<Scrubber>,
    carry: Zeroizing<Vec<u8>>,
    suppressed_carry: usize,
    redactions: u64,
}

impl fmt::Debug for ScrubStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScrubStream")
            .field("held", &self.carry.len())
            .field("suppressed_carry", &self.suppressed_carry)
            .field("redactions", &self.redactions)
            .finish_non_exhaustive()
    }
}

impl ScrubStream {
    /// Feeds one chunk and returns the output that is now safe to emit.
    pub fn push(&mut self, chunk: &[u8]) -> Zeroizing<Vec<u8>> {
        if self.scrubber.is_empty() {
            return Zeroizing::new(chunk.to_vec());
        }
        let joined: Zeroizing<Vec<u8>>;
        let buf: &[u8] = if self.carry.is_empty() {
            chunk
        } else {
            let mut j = Zeroizing::new(Vec::with_capacity(self.carry.len() + chunk.len()));
            j.extend_from_slice(&self.carry);
            j.extend_from_slice(chunk);
            joined = j;
            &joined
        };
        let mut matches = Vec::new();
        let hold = self.scrubber.scan(buf, &mut matches);
        let (out, next_suppressed, n) =
            self.scrubber
                .emit(buf, &mut matches, self.suppressed_carry, hold);
        // Fresh exact-size carry; the old one is wiped on drop.
        self.carry = Zeroizing::new(buf[hold..].to_vec());
        self.suppressed_carry = next_suppressed;
        self.redactions += n;
        out
    }

    /// Flushes the held tail at end of stream and resets the carry.
    pub fn finish(&mut self) -> Zeroizing<Vec<u8>> {
        let carry = std::mem::replace(&mut self.carry, Zeroizing::new(Vec::new()));
        let suppressed = std::mem::take(&mut self.suppressed_carry);
        if carry.is_empty() {
            return Zeroizing::new(Vec::new());
        }
        let mut matches = Vec::new();
        self.scrubber.scan(&carry, &mut matches);
        let (out, _, n) = self
            .scrubber
            .emit(&carry, &mut matches, suppressed, carry.len());
        self.redactions += n;
        out
    }

    /// Redaction tags emitted so far.
    pub fn redactions(&self) -> u64 {
        self.redactions
    }
}

/// Every encoding of `value` the scrubber looks for (spec "Scrubber" 1–5),
/// raw first, without duplicates, dropping patterns shorter than
/// [`MIN_DERIVED_PATTERN_LEN`].
pub fn derive_patterns(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut cands: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(20);
    cands.push(Zeroizing::new(value.to_vec()));
    if std::str::from_utf8(value).is_ok() {
        cands.push(json_escape(value, false));
        cands.push(json_escape(value, true));
    }
    for (upper, form) in [(true, false), (false, false), (true, true), (false, true)] {
        cands.push(percent_encode(value, upper, form));
    }
    for alphabet in [B64_STD, B64_URL] {
        cands.push(b64_encode(value, alphabet, true));
        cands.push(b64_encode(value, alphabet, false));
        for o in 0..3 {
            cands.push(b64_aligned(value, alphabet, o));
        }
    }
    cands.push(hex_encode(value, HEX_LOWER));
    cands.push(hex_encode(value, HEX_UPPER));

    let mut out: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(cands.len());
    for c in cands {
        if c.len() >= MIN_DERIVED_PATTERN_LEN && !out.iter().any(|p| p[..] == c[..]) {
            out.push(c);
        }
    }
    out
}

/// JSON string body: `"`, `\`, `\b`, `\f`, `\n`, `\r`, `\t`, other controls as
/// `\u00xx`, and `/` as `\/` when `escape_slash`.
fn json_escape(v: &[u8], escape_slash: bool) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(v.len().saturating_mul(6)));
    for &b in v {
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0c => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            b'/' if escape_slash => out.extend_from_slice(b"\\/"),
            0x00..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX_LOWER[usize::from(b >> 4)]);
                out.push(HEX_LOWER[usize::from(b & 0x0f)]);
            }
            _ => out.push(b),
        }
    }
    out
}

/// `%XX` for every byte outside `A-Z a-z 0-9 - . _ ~` (space as `+` if `form`).
fn percent_encode(v: &[u8], upper: bool, form: bool) -> Zeroizing<Vec<u8>> {
    let digits = if upper { HEX_UPPER } else { HEX_LOWER };
    let mut out = Zeroizing::new(Vec::with_capacity(v.len().saturating_mul(3)));
    for &b in v {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b);
        } else if form && b == b' ' {
            out.push(b'+');
        } else {
            out.push(b'%');
            out.push(digits[usize::from(b >> 4)]);
            out.push(digits[usize::from(b & 0x0f)]);
        }
    }
    out
}

fn hex_encode(v: &[u8], digits: &[u8; 16]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(v.len().saturating_mul(2)));
    for &b in v {
        out.push(digits[usize::from(b >> 4)]);
        out.push(digits[usize::from(b & 0x0f)]);
    }
    out
}

/// RFC 4648 base64; unused trailing bits are zero.
fn b64_encode(v: &[u8], alphabet: &[u8; 64], pad: bool) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(v.len().div_ceil(3).saturating_mul(4)));
    let sym = |n: u32, shift: u32| alphabet[((n >> shift) & 0x3f) as usize];
    let (triples, rem) = v.as_chunks::<3>();
    for &[a, b, c] in triples {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        out.extend_from_slice(&[sym(n, 18), sym(n, 12), sym(n, 6), sym(n, 0)]);
    }
    match *rem {
        [a] => {
            let n = u32::from(a) << 16;
            out.extend_from_slice(&[sym(n, 18), sym(n, 12)]);
            if pad {
                out.extend_from_slice(b"==");
            }
        }
        [a, b] => {
            let n = (u32::from(a) << 16) | (u32::from(b) << 8);
            out.extend_from_slice(&[sym(n, 18), sym(n, 12), sym(n, 6)]);
            if pad {
                out.push(b'=');
            }
        }
        _ => {}
    }
    out
}

/// The alignment-invariant interior of `v` base64-encoded at byte offset
/// `o` mod 3: `e = b64_no_pad(o zero bytes || v)`, kept as
/// `e[ceil(8o/6) .. floor(8(o+n)/6)]`.
fn b64_aligned(v: &[u8], alphabet: &[u8; 64], o: usize) -> Zeroizing<Vec<u8>> {
    let mut shifted = Zeroizing::new(Vec::with_capacity(v.len() + o));
    shifted.resize(o, 0);
    shifted.extend_from_slice(v);
    let e = b64_encode(&shifted, alphabet, false);
    let start = (8 * o).div_ceil(6);
    let end = 8 * (o + v.len()) / 6;
    Zeroizing::new(e.get(start..end).unwrap_or_default().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test-local SplitMix64 PRNG (deterministic, no external deps).
    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        /// Uniform-ish value in `0..n` (`n > 0`).
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    fn scrubber(secrets: &[(&str, &[u8])]) -> Arc<Scrubber> {
        Arc::new(Scrubber::build(secrets))
    }

    /// Streams `chunks` through a fresh [`ScrubStream`], returning the
    /// concatenated output and the redaction count.
    fn run_chunks(s: &Arc<Scrubber>, chunks: &[&[u8]]) -> (Vec<u8>, u64) {
        let mut st = s.stream();
        let mut out = Vec::new();
        for c in chunks {
            out.extend_from_slice(&st.push(c));
        }
        out.extend_from_slice(&st.finish());
        (out, st.redactions())
    }

    fn all(s: &Scrubber, input: &[u8]) -> (Vec<u8>, u64) {
        let (out, n) = s.scrub_all(input);
        (out.to_vec(), n)
    }

    /// Splits `input` at the sorted cut points.
    fn split_at_cuts<'a>(input: &'a [u8], cuts: &[usize]) -> Vec<&'a [u8]> {
        let mut parts = Vec::with_capacity(cuts.len() + 1);
        let mut prev = 0;
        for &c in cuts {
            parts.push(&input[prev..c]);
            prev = c;
        }
        parts.push(&input[prev..]);
        parts
    }

    /// Asserts chunked output equals single-shot output for every one- and
    /// two-cut split of `input`.
    fn assert_every_split_parity(s: &Arc<Scrubber>, input: &[u8]) {
        let want = all(s, input);
        for i in 0..=input.len() {
            assert_eq!(
                run_chunks(s, &split_at_cuts(input, &[i])),
                want,
                "split at {i}"
            );
            for j in i..=input.len() {
                assert_eq!(
                    run_chunks(s, &split_at_cuts(input, &[i, j])),
                    want,
                    "split at {i},{j}"
                );
            }
        }
        // Byte-at-a-time.
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        assert_eq!(run_chunks(s, &bytes), want, "byte-at-a-time");
    }

    const TOK: &str = "p@s \"w/o\"\r\n\t\u{1}\\??>~\u{e9}!x";

    #[test]
    fn every_encoding_redacted() {
        let value = TOK.as_bytes();
        assert_eq!(value.len(), 22);
        assert_ne!(value.len() % 3, 0);
        let s = scrubber(&[("tok", value)]);

        let standalone: &[&[u8]] = &[
            // Raw.
            value,
            // JSON, plain and with `\/`.
            br#"p@s \"w/o\"\r\n\t\u0001\\??>~"#,
            br#"p@s \"w\/o\"\r\n\t\u0001\\??>~"#,
            // Percent: upper, lower, form (upper/lower).
            b"p%40s%20%22w%2Fo%22%0D%0A%09%01%5C%3F%3F%3E~%C3%A9%21x",
            b"p%40s%20%22w%2fo%22%0d%0a%09%01%5c%3f%3f%3e~%c3%a9%21x",
            b"p%40s+%22w%2Fo%22%0D%0A%09%01%5C%3F%3F%3E~%C3%A9%21x",
            b"p%40s+%22w%2fo%22%0d%0a%09%01%5c%3f%3f%3e~%c3%a9%21x",
            // Base64 standalone: std / url, padded / unpadded.
            b"cEBzICJ3L28iDQoJAVw/Pz5+w6kheA==",
            b"cEBzICJ3L28iDQoJAVw/Pz5+w6kheA",
            b"cEBzICJ3L28iDQoJAVw_Pz5-w6kheA==",
            b"cEBzICJ3L28iDQoJAVw_Pz5-w6kheA",
            // Hex lower / upper.
            b"7040732022772f6f220d0a09015c3f3f3e7ec3a92178",
            b"7040732022772F6F220D0A09015C3F3F3E7EC3A92178",
        ];
        for (k, enc) in standalone.iter().enumerate() {
            // The JSON entries above stop before the non-ASCII tail; complete them.
            let mut enc = enc.to_vec();
            if k == 1 || k == 2 {
                enc.extend_from_slice("\u{e9}!x".as_bytes());
            }
            let mut input = b"pre ".to_vec();
            input.extend_from_slice(&enc);
            input.extend_from_slice(b" post");
            assert_eq!(
                all(&s, &input),
                (b"pre [REDACTED:tok] post".to_vec(), 1),
                "encoding #{k}: {}",
                String::from_utf8_lossy(&enc)
            );
        }
        // JSON form produced by serde_json matches the derived JSON pattern.
        let json = serde_json::to_string(TOK).unwrap();
        assert_eq!(all(&s, json.as_bytes()).0, b"\"[REDACTED:tok]\"");

        // Embedded base64 at 3-alignment offsets 0/1/2, with arbitrary
        // neighbouring bytes (std and url-safe alphabets).
        let embedded: &[(&[u8], &[u8])] = &[
            (b"cEBzICJ3L28iDQoJAVw/Pz5+w6kheO4R", b"[REDACTED:tok]O4R"),
            (b"cEBzICJ3L28iDQoJAVw_Pz5-w6kheO4R", b"[REDACTED:tok]O4R"),
            (
                b"pXBAcyAidy9vIg0KCQFcPz8+fsOpIXjuEQ==",
                b"pX[REDACTED:tok]juEQ==",
            ),
            (
                b"pXBAcyAidy9vIg0KCQFcPz8-fsOpIXjuEQ==",
                b"pX[REDACTED:tok]juEQ==",
            ),
            (
                b"WsNwQHMgIncvbyINCgkBXD8/Pn7DqSF47hE=",
                b"WsN[REDACTED:tok]7hE=",
            ),
            (
                b"WsNwQHMgIncvbyINCgkBXD8_Pn7DqSF47hE=",
                b"WsN[REDACTED:tok]7hE=",
            ),
        ];
        for (input, want) in embedded {
            assert_eq!(
                all(&s, input),
                (want.to_vec(), 1),
                "embedded {}",
                String::from_utf8_lossy(input)
            );
        }
        // Cross-check the embedded cases against the base64 crate directly.
        use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_URL_SAFE};
        for pre in [&b""[..], b"\xa5", b"\x5a\xc3"] {
            let mut raw = pre.to_vec();
            raw.extend_from_slice(value);
            raw.extend_from_slice(b"\xee\x11");
            for enc in [BASE64_STANDARD.encode(&raw), BASE64_URL_SAFE.encode(&raw)] {
                let (out, n) = all(&s, enc.as_bytes());
                assert_eq!(n, 1, "{enc}");
                assert!(out.windows(14).any(|w| w == b"[REDACTED:tok]"));
            }
        }
    }

    #[test]
    fn abababab_split_parity() {
        let s = scrubber(&[("s", b"abababab")]);
        // In "abababababX" (11 bytes), matches [0..8) and [2..10) strictly overlap
        // and merge to [0..10), redacting both occurrences with zero leaked bytes.
        let input = b"abababababX";
        let want = (b"[REDACTED:s]X".to_vec(), 1);
        assert_eq!(all(&s, input), want);
        assert_eq!(run_chunks(&s, &[b"abababab", b"ab", b"X"]), want);
        assert_eq!(run_chunks(&s, &[b"abababab", b"a", b"bX"]), want);
        assert_eq!(run_chunks(&s, &[b"ababababa", b"b", b"X"]), want);
        // The literal 10-byte `"abababab" | "a" | "X"` split has only [0..8).
        assert_eq!(
            run_chunks(&s, &[b"abababab", b"a", b"X"]),
            (b"[REDACTED:s]aX".to_vec(), 1)
        );
        assert_every_split_parity(&s, input);
        assert_every_split_parity(&s, b"abababababababababX");
        assert_every_split_parity(&s, b"ababababaX");
    }

    #[test]
    fn overlapping_secrets_every_split_offset_parity() {
        let s = scrubber(&[("A", b"abcdefgh"), ("B", b"efghijkl")]);
        assert_eq!(
            run_chunks(&s, &[b"abcdefgh", b"i", b"Z"]),
            (b"[REDACTED:A]iZ".to_vec(), 1)
        );
        assert_eq!(all(&s, b"abcdefghiZ"), (b"[REDACTED:A]iZ".to_vec(), 1));
        // Strictly overlapping A [0..8) and B [4..12) merge to [0..12): zero bytes of B leak.
        assert_eq!(all(&s, b"abcdefghijkl"), (b"[REDACTED:A]".to_vec(), 1));
        assert_eq!(
            run_chunks(&s, &[b"abcdefgh", b"i", b"jkl"]),
            (b"[REDACTED:A]".to_vec(), 1)
        );
        assert_eq!(all(&s, b"xxefghijkl"), (b"xx[REDACTED:B]".to_vec(), 1));
        assert_every_split_parity(&s, b"abcdefghiZ");
        assert_every_split_parity(&s, b"abcdefghijkl");
        assert_every_split_parity(&s, b"q abcdefghijkl efghijklabcdefgh abcdefgh|efghijkl\n");
    }

    #[test]
    fn adjacent_secrets_emit_two_tags() {
        let s = scrubber(&[("A", b"abcdefgh"), ("B", b"efghijkl")]);
        let input = b"<abcdefghefghijkl>";
        assert_eq!(all(&s, input), (b"<[REDACTED:A][REDACTED:B]>".to_vec(), 2));
        assert_every_split_parity(&s, input);
        // Same secret twice back to back.
        assert_eq!(
            all(&s, b"abcdefghabcdefgh"),
            (b"[REDACTED:A][REDACTED:A]".to_vec(), 2)
        );
    }

    #[test]
    fn padded_b64_every_offset_parity() {
        // n % 3 == 1 → "==" padding.
        let p1: &[u8] = b"hunter2hunter2!";
        let p1 = &p1[..10];
        assert_eq!(p1.len() % 3, 1);
        use base64::prelude::{Engine as _, BASE64_STANDARD};
        let enc = BASE64_STANDARD.encode(p1);
        assert!(enc.ends_with("=="));
        let s = scrubber(&[("p1", p1)]);
        let input = format!("data: {enc}\n");
        assert_eq!(
            all(&s, input.as_bytes()),
            (b"data: [REDACTED:p1]\n".to_vec(), 1)
        );
        assert_every_split_parity(&s, input.as_bytes());
        let twice = format!("{enc}{enc}={enc}");
        assert_every_split_parity(&s, twice.as_bytes());
    }

    #[test]
    fn empty_vault_passthrough() {
        for s in [Arc::new(Scrubber::empty()), scrubber(&[])] {
            assert!(s.is_empty());
            assert_eq!(s.max_pattern_len(), 0);
            assert_eq!(s.pattern_count(), 0);
            let input = b"anything goes \x00\xff here";
            assert_eq!(all(&s, input), (input.to_vec(), 0));
            assert_eq!(all(&s, b""), (Vec::new(), 0));
            let mut st = s.stream();
            assert_eq!(&st.push(b"abc")[..], b"abc");
            assert_eq!(&st.push(b"")[..], b"");
            assert_eq!(&st.push(b"def")[..], b"def");
            assert!(st.finish().is_empty());
            assert_eq!(st.redactions(), 0);
            assert_eq!(s.scrub_str("hello"), "hello");
        }
    }

    #[test]
    fn prompt_flushes_zero_held_bytes() {
        let mut rng = SplitMix64(7);
        let big: Vec<u8> = (0..65_536)
            .map(|_| {
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"[rng.below(62)]
            })
            .collect();
        let s = scrubber(&[("big", &big)]);
        assert!(s.max_pattern_len() >= 131_072);
        let mut st = s.stream();
        assert_eq!(&st.push(b"Password: ")[..], b"Password: ");
        assert!(st.carry.is_empty());
        assert_eq!(&st.push(b"ok\n")[..], b"ok\n");
        assert!(st.carry.is_empty());
        assert!(st.finish().is_empty());
        assert_eq!(st.redactions(), 0);

        // Holding is bounded by the longest matching prefix, never the
        // whole max pattern length.
        let mut st = s.stream();
        let mut chunk = b"Password: ".to_vec();
        chunk.extend_from_slice(&big[..5]);
        assert_eq!(&st.push(&chunk)[..], b"Password: ");
        assert_eq!(st.carry.len(), 5);
        assert_eq!(&st.finish()[..], &big[..5]);

        // The full secret streamed in pieces is redacted.
        let mut input = b"Password: ".to_vec();
        input.extend_from_slice(&big);
        input.push(b'\n');
        let chunks: Vec<&[u8]> = input.chunks(4093).collect();
        assert_eq!(
            run_chunks(&s, &chunks),
            (b"Password: [REDACTED:big]\n".to_vec(), 1)
        );
    }

    #[test]
    fn fixed_seed_10000_random_chunkings_match() {
        let secrets: &[(&str, &[u8])] = &[
            ("ab", b"abababab"),
            ("aab", b"aabaabaa"),
            ("A", b"abcdefgh"),
            ("B", b"efghijkl"),
            ("C", b"ghijklmnop"),
            ("bin", b"\x00\xff/+?a b\"\\\n"),
            ("pad", b"zzzzzzzzzz"),
        ];
        let s = scrubber(secrets);

        // Fragment pool: derived encodings and pieces of them, plus noise.
        let mut pool: Vec<Vec<u8>> = Vec::new();
        for (_, v) in secrets {
            for p in derive_patterns(v) {
                pool.push(p.to_vec());
                let half = p.len() / 2;
                pool.push(p[..half].to_vec());
                pool.push(p[half..].to_vec());
                pool.push(p[..p.len() - 1].to_vec());
            }
        }
        for noise in [
            &b"a"[..],
            b"b",
            b"ab",
            b"X",
            b"\n",
            b": ",
            b"=",
            b"efgh",
            b"ijkl",
        ] {
            pool.push(noise.to_vec());
        }

        let mut rng = SplitMix64(0x5EED_0000_2026_1209);
        let mut total_redactions = 0u64;
        for iter in 0..10_000 {
            let mut input = Vec::new();
            for _ in 0..rng.below(24) {
                input.extend_from_slice(&pool[rng.below(pool.len())]);
            }
            let want = all(&s, &input);
            total_redactions += want.1;
            let mut cuts: Vec<usize> = (0..rng.below(8))
                .map(|_| rng.below(input.len() + 1))
                .collect();
            cuts.sort_unstable();
            let got = run_chunks(&s, &split_at_cuts(&input, &cuts));
            assert_eq!(got, want, "iteration {iter}, cuts {cuts:?}");
        }
        assert!(total_redactions > 10_000, "fixture exercises redaction");
    }

    #[test]
    fn dedupe_lexical_first_name_wins() {
        let one = Scrubber::build(&[("solo", b"same-value")]);
        let s = Scrubber::build(&[("zeta", b"same-value"), ("alpha", b"same-value")]);
        assert_eq!(s.pattern_count(), one.pattern_count());
        assert_eq!(
            all(&s, b"x same-value y"),
            (b"x [REDACTED:alpha] y".to_vec(), 1)
        );
        // A pattern shared across different secrets: `mm`'s lowercase hex is
        // `zz`'s raw value; the lexically first name owns it.
        let s = Scrubber::build(&[("zz", b"6162636465666768"), ("mm", b"abcdefgh")]);
        assert_eq!(all(&s, b"6162636465666768").0, b"[REDACTED:mm]");
        assert_eq!(all(&s, b"abcdefgh").0, b"[REDACTED:mm]");
        // `zz`'s own derived forms still map to `zz`.
        assert_eq!(
            all(&s, b"36313632363336343635363636373638").0,
            b"[REDACTED:zz]"
        );
    }

    #[test]
    fn short_derived_patterns_dropped() {
        let pats = derive_patterns(b"abcd");
        assert!(pats.iter().all(|p| p.len() >= MIN_DERIVED_PATTERN_LEN));
        assert!(!pats.iter().any(|p| &p[..] == b"abcd"));
        assert!(!pats.iter().any(|p| &p[..] == b"YWJjZ"));
        assert!(pats.iter().any(|p| &p[..] == b"61626364"));
        assert!(pats.iter().any(|p| &p[..] == b"YWJjZA"));
        assert!(pats.iter().any(|p| &p[..] == b"YWJjZA=="));
        // No duplicates within one secret's derivation.
        for (i, a) in pats.iter().enumerate() {
            assert!(pats[i + 1..].iter().all(|b| b[..] != a[..]));
        }
        let s = Scrubber::build(&[("short", b"abcd")]);
        assert_eq!(all(&s, b"x abcd y"), (b"x abcd y".to_vec(), 0));
        assert_eq!(all(&s, b"x 61626364 y").0, b"x [REDACTED:short] y");

        let pats = derive_patterns(b"abcdefgh");
        assert!(!pats.is_empty());
        assert_eq!(&pats[0][..], b"abcdefgh");
        assert!(pats.iter().all(|p| p.len() >= MIN_DERIVED_PATTERN_LEN));
    }

    #[test]
    fn scrub_str_redacts_messages() {
        let s = Scrubber::build(&[
            ("gh", b"ghp_abcdef123456"),
            ("uni", "pässwörd-ü".as_bytes()),
        ]);
        assert_eq!(
            s.scrub_str("error: token ghp_abcdef123456 rejected"),
            "error: token [REDACTED:gh] rejected"
        );
        assert_eq!(
            s.scrub_str("auth \"pässwörd-ü\" failed"),
            "auth \"[REDACTED:uni]\" failed"
        );
        assert_eq!(s.scrub_str("nothing secret"), "nothing secret");
        // Non-UTF-8 secret matching a partial character still yields a String.
        let s = Scrubber::build(&[("bin", b"\xa9secretbin")]);
        assert_eq!(
            s.scrub_str("caf\u{e9}secretbin!"),
            "caf\u{fffd}[REDACTED:bin]!"
        );
    }

    #[test]
    fn scrub_stream_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<ScrubStream>();
        assert_send::<Arc<Scrubber>>();
    }
}
