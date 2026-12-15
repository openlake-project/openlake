//! Axum `IntoResponse` for our error types.
//!
//! Maps `AuthError` and `StorageError` onto the standard S3 XML error
//! envelope (`<Error><Code/><Message/><Resource/></Error>`) with the
//! correct HTTP status.

use axum::extract::Request;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use openlake_storage::StorageError;

use crate::auth::AuthError;

/// One error kind covering every shape an S3 handler can return.
/// Variants match the S3 error-code taxonomy; mapping to HTTP status
/// and wire `Code` happens in `IntoResponse`.
#[derive(Debug)]
pub enum AppError {
    Auth(AuthError),
    Storage(StorageError),
    BadRequest(&'static str),
    InvalidArgument(&'static str),
    Malformed(&'static str),
    InvalidDigest,
    NotImplemented(&'static str),
}

impl From<AuthError> for AppError {
    fn from(e: AuthError) -> Self {
        AppError::Auth(e)
    }
}
impl From<StorageError> for AppError {
    fn from(e: StorageError) -> Self {
        AppError::Storage(e)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let resource = "";
        let (status, code, message) = match &self {
            AppError::Auth(e) => {
                let (status, code) = e.status_and_code();
                (status, code.to_owned(), e.to_string())
            }
            AppError::Storage(e) => map_storage(e),
            AppError::BadRequest(msg) => {
                (StatusCode::BAD_REQUEST, "BadRequest".into(), (*msg).into())
            }
            AppError::InvalidArgument(msg) => (
                StatusCode::BAD_REQUEST,
                "InvalidArgument".into(),
                (*msg).into(),
            ),
            AppError::Malformed(msg) => (
                StatusCode::BAD_REQUEST,
                "MalformedRequest".into(),
                (*msg).into(),
            ),
            AppError::InvalidDigest => (
                StatusCode::BAD_REQUEST,
                "InvalidDigest".into(),
                "The Content-MD5 you specified is not valid".into(),
            ),
            AppError::NotImplemented(msg) => (
                StatusCode::NOT_IMPLEMENTED,
                "NotImplemented".into(),
                (*msg).into(),
            ),
        };

        let body = encode_error_xml(&code, &message, resource);
        Response::builder()
            .status(status)
            .header(axum::http::header::CONTENT_TYPE, "application/xml")
            .body(axum::body::Body::from(body))
            .expect("response builder is infallible for static headers")
    }
}

fn map_storage(e: &StorageError) -> (StatusCode, String, String) {
    let (status, code) = match e {
        StorageError::ObjectNotFound { .. } => (StatusCode::NOT_FOUND, "NoSuchKey"),
        StorageError::NoSuchUpload(_) => (StatusCode::NOT_FOUND, "NoSuchUpload"),
        StorageError::InvalidUploadId(_) => (StatusCode::BAD_REQUEST, "InvalidArgument"),
        StorageError::VersionNotFound { .. } => (StatusCode::NOT_FOUND, "NoSuchVersion"),
        StorageError::BucketNotFound(_) => (StatusCode::NOT_FOUND, "NoSuchBucket"),
        StorageError::BucketAlreadyExists(_) => (StatusCode::CONFLICT, "BucketAlreadyExists"),
        StorageError::BucketNotEmpty(_) => (StatusCode::CONFLICT, "BucketNotEmpty"),
        StorageError::InvalidBucketName(_) => (StatusCode::BAD_REQUEST, "InvalidBucketName"),
        StorageError::InvalidObjectKey(_) => (StatusCode::BAD_REQUEST, "InvalidObjectName"),
        StorageError::LockTimeout(_) => (StatusCode::SERVICE_UNAVAILABLE, "SlowDown"),
        StorageError::LockLost(_) => (StatusCode::SERVICE_UNAVAILABLE, "SlowDown"),
        StorageError::BadDigest => (StatusCode::BAD_REQUEST, "BadDigest"),
        // Both consensus failures map to 503 (transient — the cluster
        // is currently unable to satisfy this read; retry may succeed
        // once heal restores quorum). Distinct error codes so operators
        // can tell the two failure modes apart in S3 logs.
        StorageError::InsufficientOnlineDrives { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable")
        }
        StorageError::InconsistentMeta { .. } => {
            (StatusCode::SERVICE_UNAVAILABLE, "ServiceUnavailable")
        }
        StorageError::Io(err) => map_io(err),
    };
    (status, code.to_owned(), e.to_string())
}

fn map_io(err: &openlake_io::IoError) -> (StatusCode, &'static str) {
    match err {
        // The signed body does not hash to what the client declared.
        openlake_io::IoError::Decode(msg) if msg == "sha256 mismatch" => {
            (StatusCode::BAD_REQUEST, "XAmzContentSHA256Mismatch")
        }
        // aws-chunked framing faults and the engine's exact-size probe
        // are client errors. Without this they would surface as 500 and
        // SDKs would retry the whole upload.
        openlake_io::IoError::Decode(msg) if msg.starts_with("aws-chunked:") => {
            (StatusCode::BAD_REQUEST, "IncompleteBody")
        }
        openlake_io::IoError::InvalidArgument(msg)
            if msg.starts_with("put: source produced more") =>
        {
            (StatusCode::BAD_REQUEST, "IncompleteBody")
        }
        _ => (StatusCode::INTERNAL_SERVER_ERROR, "InternalError"),
    }
}

#[derive(Serialize)]
#[serde(rename = "Error")]
struct S3ErrorBody<'a> {
    #[serde(rename = "Code")]
    code: &'a str,
    #[serde(rename = "Message")]
    message: &'a str,
    #[serde(rename = "Resource")]
    resource: &'a str,
}

fn encode_error_xml(code: &str, message: &str, resource: &str) -> Vec<u8> {
    let payload = S3ErrorBody {
        code,
        message,
        resource,
    };
    let mut s = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    quick_xml::se::to_writer(&mut s, &payload).expect("xml serialize");
    s.into_bytes()
}

/// Fallback response for paths that don't match any registered route.
pub async fn not_found(_req: Request) -> Response {
    AppError::Malformed("no route matches method+path").into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use openlake_io::IoError;

    #[test]
    fn aws_chunked_framing_errors_map_to_400() {
        let (status, code) = map_io(&IoError::Decode("aws-chunked: bad chunk size".into()));
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "IncompleteBody");
    }

    #[test]
    fn sha_mismatch_maps_to_xamzcontent_mismatch() {
        let (status, code) = map_io(&IoError::Decode("sha256 mismatch".into()));
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "XAmzContentSHA256Mismatch");
    }

    #[test]
    fn engine_overrun_maps_to_400() {
        let err =
            IoError::InvalidArgument("put: source produced more than the declared 4 bytes".into());
        let (status, code) = map_io(&err);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "IncompleteBody");
    }

    #[test]
    fn unrelated_io_errors_stay_500() {
        let (status, code) = map_io(&IoError::Decode("bucket meta bad magic".into()));
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(code, "InternalError");
    }
}
