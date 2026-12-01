pub mod build;
pub mod error;
pub mod resolve;
pub mod rpc;

pub use build::{BuildResult, clone_and_build, clone_and_build_group};
pub use error::AurError;
pub use resolve::{AurTarget, group_aur_targets, resolve_aur_targets};
pub use rpc::{AurPackage, info as aur_info, search as aur_search, suggest as aur_suggest};
