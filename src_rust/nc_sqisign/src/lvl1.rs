//! SQIsign level I (SQIsign_p324_3).

// The three paths are relative to the directory of this file (`src/`); see the note in `lib.rs`.
#[cfg(feature = "ec")]
#[path = "gf/fp_p324_3.rs"]
pub(crate) mod fp_level;
#[path = "lvlx/mod.rs"]
pub(crate) mod imp;
#[path = "precomp/p324_3.rs"]
pub(crate) mod params;

level_api!();
