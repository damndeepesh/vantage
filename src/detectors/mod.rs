//! Language detectors compiled into the binary.

use crate::detector::Detector;

mod go;
mod go_rules;

/// Every detector enabled in this build.
pub fn all() -> Vec<Box<dyn Detector>> {
    vec![Box::new(go::GoDetector)]
}
