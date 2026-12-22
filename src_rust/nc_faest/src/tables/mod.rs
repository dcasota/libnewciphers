//! The public bilinear VOLE-multiplication tables of FAEST v3 (generated from
//! `src/faest/upstream/tables/*.h` of faest-ref 3.0.0; since the update to faest-ref 3.1.0 the
//! headers are `src/faest/upstream/tables_*.h`, with the same values: the Python test suite
//! compares its copy of these tables with the 3.1.0 headers, and the known-answer tests of
//! this crate depend on them). The arrays are `#[rustfmt::skip]`: rustfmt would put every word
//! on a line of its own; four words per line keep the rows of the headers recognisable.

/// One table set. Every row is an F_2 bit vector packed little-endian into `u64` words.
pub(crate) struct Tables {
    pub f: &'static [u64],
    pub g: &'static [u64],
    pub w_tree: &'static [u64],
    pub w_gate: &'static [u64],
    pub w_crt: &'static [u64],
    pub tree_moduli: &'static [u64],
    pub m_tree: &'static [u64],
    pub f_words: usize,
    pub g_words: usize,
    pub w_tree_words: usize,
    pub w_gate_words: usize,
    pub w_crt_words: usize,
}

pub(crate) mod t128f;
pub(crate) mod t128s;
pub(crate) mod t192f;
pub(crate) mod t192s;
pub(crate) mod t256f;
pub(crate) mod t256s;
pub(crate) mod tem_192f;
pub(crate) mod tem_192s;
