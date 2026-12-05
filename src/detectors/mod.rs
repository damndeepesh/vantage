//! Language detectors compiled into the binary.

use crate::detector::Detector;

mod certfile;
mod configfile;
mod go;
mod go_rules;
mod python;
mod python_rules;

/// TLS suite-name parsing is shared with the endpoint probe (the names are IANA's).
pub(crate) use go_rules::cipher_suite_algorithms;

/// Every detector enabled in this build.
pub fn all() -> Vec<Box<dyn Detector>> {
    vec![
        Box::new(go::GoDetector),
        Box::new(python::PythonDetector),
        Box::new(certfile::CertFileDetector),
        Box::new(configfile::ConfigFileDetector),
    ]
}

/// The Go detector alone: the accuracy benchmarks are Go corpora, and a second language must not
/// show up in them as unlabelled findings.
pub fn go_only() -> Vec<Box<dyn Detector>> {
    vec![Box::new(go::GoDetector)]
}
