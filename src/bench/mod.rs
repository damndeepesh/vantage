//! Accuracy measurement for detectors: label parsing, scoring and reports.
//!
//! Labels say what a perfect detector would report; [`score::score`] compares them
//! with real findings. Nothing here is used by `vantage scan`.

pub mod blind;
pub mod corpus;
pub mod gate;
pub mod report;
pub mod run;
pub mod score;
pub mod want;
