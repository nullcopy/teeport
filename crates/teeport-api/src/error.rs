/// Content-free errors. No nested parser/provider errors or request strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidRequest,
    UnsupportedField,
    InvalidConversation,
    ContextLengthExceeded,
    MissingCredential,
    InvalidCredential,
    UpstreamAuthenticationFailed,
    HostRejected,
    OriginRejected,
    NotFound,
    ModelNotAvailable,
    MethodNotAllowed,
    NotAcceptable,
    RequestTimeout,
    RequestTooLarge,
    UnsupportedMediaType,
    HeadersTooLarge,
    CapacityExceeded,
    UpstreamRateLimited,
    UpstreamFailed,
    InvalidCompletion,
    ResponseTooLarge,
    AdmissionDenied,
    VerificationUnavailable,
    NotReady,
    DeadlineExceeded,
    InternalError,
}

impl Error {
    pub fn status(self) -> u16 {
        use Error::*;
        match self {
            InvalidRequest | UnsupportedField | InvalidConversation | ContextLengthExceeded => 400,
            MissingCredential | InvalidCredential | UpstreamAuthenticationFailed => 401,
            HostRejected | OriginRejected => 403,
            NotFound | ModelNotAvailable => 404,
            MethodNotAllowed => 405,
            NotAcceptable => 406,
            RequestTimeout => 408,
            RequestTooLarge => 413,
            UnsupportedMediaType => 415,
            HeadersTooLarge => 431,
            CapacityExceeded | UpstreamRateLimited => 429,
            UpstreamFailed | InvalidCompletion | ResponseTooLarge => 502,
            AdmissionDenied | VerificationUnavailable | NotReady => 503,
            DeadlineExceeded => 504,
            InternalError => 500,
        }
    }

    pub fn code(self) -> &'static str {
        use Error::*;
        match self {
            InvalidRequest => "invalid_request",
            UnsupportedField => "unsupported_field",
            InvalidConversation => "invalid_conversation",
            ContextLengthExceeded => "context_length_exceeded",
            MissingCredential => "missing_credential",
            InvalidCredential => "invalid_credential",
            UpstreamAuthenticationFailed => "upstream_authentication_failed",
            HostRejected => "host_rejected",
            OriginRejected => "origin_rejected",
            NotFound => "not_found",
            ModelNotAvailable => "model_not_available",
            MethodNotAllowed => "method_not_allowed",
            NotAcceptable => "not_acceptable",
            RequestTimeout => "request_timeout",
            RequestTooLarge => "request_too_large",
            UnsupportedMediaType => "unsupported_media_type",
            HeadersTooLarge => "headers_too_large",
            CapacityExceeded => "capacity_exceeded",
            UpstreamRateLimited => "upstream_rate_limited",
            UpstreamFailed => "upstream_failed",
            InvalidCompletion => "invalid_completion",
            ResponseTooLarge => "response_too_large",
            AdmissionDenied => "admission_denied",
            VerificationUnavailable => "verification_unavailable",
            NotReady => "not_ready",
            DeadlineExceeded => "deadline_exceeded",
            InternalError => "internal_error",
        }
    }

    pub fn message(self) -> &'static str {
        use Error::*;
        match self {
            MissingCredential => "A bearer credential is required.",
            InvalidCredential => "The bearer credential is invalid.",
            HostRejected => "The request host is not allowed.",
            OriginRejected => "Browser origins are not allowed.",
            _ => self.code(),
        }
    }
}

impl From<teeport_codec::Error> for Error {
    fn from(value: teeport_codec::Error) -> Self {
        use teeport_codec::Error as C;
        match value {
            C::Request => Self::InvalidRequest,
            C::Field => Self::UnsupportedField,
            C::Conversation | C::Schema => Self::InvalidConversation,
            C::Limit => Self::RequestTooLarge,
            C::Completion => Self::InvalidCompletion,
            C::Randomness => Self::InternalError,
        }
    }
}
