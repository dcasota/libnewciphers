//! Level-generic code (C: the `lvlx` sources). This module is compiled once per parameter set;
//! `params` are the constants of the level.
#![allow(dead_code)]

pub(crate) use super::params;

#[cfg(feature = "mp")]
pub mod mp;

#[cfg(feature = "ec")]
pub mod gf;
#[cfg(feature = "ec")]
pub mod ec;
#[cfg(feature = "ec")]
pub mod hd;
#[cfg(feature = "ec")]
pub mod verification;

#[cfg(feature = "quat")]
pub mod quaternion;

#[cfg(feature = "sign")]
pub mod id2iso;
#[cfg(feature = "sign")]
pub mod signature;
