//! Content-free denial diagnostics have no admission conversion.
use crate::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MissingProperty {
    Cpu,
    KeyNonce,
    Workload,
    GpuState,
    CpuGpuRelationship,
    ConfidentialServingPath,
}

pub struct DiagnosticReport {
    missing: Vec<MissingProperty>,
}

impl DiagnosticReport {
    /// Caller observations can describe missing checks, never successful proofs.
    pub fn missing(properties: &[MissingProperty]) -> Result<Self, Error> {
        if properties.is_empty() || properties.len() > 6 {
            return Err(Error::Invalid);
        }
        let mut missing = Vec::new();
        for property in properties {
            if missing.contains(property) {
                return Err(Error::Invalid);
            }
            missing.push(*property);
        }
        Ok(Self { missing })
    }

    pub fn missing_properties(&self) -> &[MissingProperty] {
        &self.missing
    }

    /// Diagnostic execution never evaluates inference admission.
    pub fn inference_admission(&self) -> &'static str {
        "not_evaluated"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostics_describe_missing_properties_without_success_authority() {
        let report = DiagnosticReport::missing(&[MissingProperty::CpuGpuRelationship]).unwrap();
        assert_eq!(report.inference_admission(), "not_evaluated");
        assert_eq!(
            report.missing_properties(),
            &[MissingProperty::CpuGpuRelationship]
        );
        assert!(DiagnosticReport::missing(&[]).is_err());
        assert!(DiagnosticReport::missing(&[MissingProperty::Cpu, MissingProperty::Cpu]).is_err());
    }
}
