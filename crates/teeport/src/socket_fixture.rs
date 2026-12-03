//! Test-only actual-socket orchestration. Not authentic hardware admission.
use teeport_api::Error;
use teeport_codec::{ProtectedTranscript, ValidatedCompletion};
use teeport_foundation::limits::Limits;
use teeport_runtime::RequestPermit;

pub(crate) struct FixtureBackend;
impl FixtureBackend {
    pub async fn infer(
        &self,
        _transcript: ProtectedTranscript,
        _credential: teeport_api::Credential,
        _permit: RequestPermit,
        _limits: Limits,
    ) -> Result<(RequestPermit, ValidatedCompletion), Error> {
        Err(Error::AdmissionDenied)
    }
}
