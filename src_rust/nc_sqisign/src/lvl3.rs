//! SQIsign level III (SQIsign_p500_27).

// The three paths are relative to the directory of this file (`src/`); see the note in `lib.rs`.
#[cfg(feature = "ec")]
#[path = "gf/fp_p500_27.rs"]
pub(crate) mod fp_level;
// Every level compiles the shared lvlx sources with its own parameters, as the C build does.
#[allow(clippy::duplicate_mod)]
#[path = "lvlx/mod.rs"]
pub(crate) mod imp;
#[path = "precomp/p500_27.rs"]
pub(crate) mod params;

level_api!();
