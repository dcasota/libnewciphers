//! SQIsign level V (SQIsign_p664_17).

// The three paths are relative to the directory of this file (`src/`); see the note in `lib.rs`.
#[cfg(feature = "ec")]
#[path = "gf/fp_p664_17.rs"]
pub(crate) mod fp_level;
#[path = "lvlx/mod.rs"]
pub(crate) mod imp;
#[path = "precomp/p664_17.rs"]
pub(crate) mod params;

level_api!();
