//! SQIsign level III (SQIsign_p500_27).

// The three paths are relative to the directory of this file (`src/`); see the note in `lib.rs`.
#[path = "precomp/p500_27.rs"]
pub(crate) mod params;
#[cfg(feature = "ec")]
#[path = "gf/fp_p500_27.rs"]
pub(crate) mod fp_level;
#[path = "lvlx/mod.rs"]
pub(crate) mod imp;

level_api!();
