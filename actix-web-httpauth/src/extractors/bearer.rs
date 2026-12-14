//! Extractor for the "Bearer" HTTP Authentication Scheme.

use std::{
    borrow::Cow,
    default::Default,
    future::{ready, Ready},
};

use actix_web::{dev::Payload, http::header::Header, FromRequest, HttpRequest};

use super::{config::AuthExtractorConfig, errors::AuthenticationError};
pub use crate::headers::www_authenticate::bearer::Error;
use crate::headers::{
    authorization::{self, ParseError, Scheme as _},
    www_authenticate::bearer,
};

/// [`BearerAuth`] extractor configuration.
#[derive(Debug, Clone, Default)]
pub struct Config(bearer::Bearer);

impl Config {
    /// Set challenge `scope` attribute.
    ///
    /// The `"scope"` attribute is a space-delimited list of case-sensitive
    /// scope values indicating the required scope of the access token for
    /// accessing the requested resource.
    pub fn scope<T: Into<Cow<'static, str>>>(mut self, value: T) -> Config {
        self.0.scope = Some(value.into());
        self
    }

    /// Set challenge `realm` attribute.
    ///
    /// The "realm" attribute indicates the scope of protection in the manner
    /// described in HTTP/1.1 [RFC 2617](https://www.rfc-editor.org/info/rfc2617/#section-1.2).
    pub fn realm<T: Into<Cow<'static, str>>>(mut self, value: T) -> Config {
        self.0.realm = Some(value.into());
        self
    }
}

impl AsRef<bearer::Bearer> for Config {
    fn as_ref(&self) -> &bearer::Bearer {
        &self.0
    }
}

impl AuthExtractorConfig for Config {
    type Inner = bearer::Bearer;

    fn into_inner(self) -> Self::Inner {
        self.0
    }
}

/// Extractor for HTTP Bearer auth
///
/// # Examples
/// ```
/// use actix_web_httpauth::extractors::bearer::BearerAuth;
///
/// async fn index(auth: BearerAuth) -> String {
///     format!("Hello, user with token {}!", auth.token())
/// }
/// ```
///
/// If authentication fails, this extractor fetches the [`Config`] instance
/// from the [app data] in order to properly form the `WWW-Authenticate`
/// response header.
///
/// # Examples
/// ```
/// use actix_web::{web, App};
/// use actix_web_httpauth::extractors::bearer::{self, BearerAuth};
///
/// async fn index(auth: BearerAuth) -> String {
///     format!("Hello, {}!", auth.token())
/// }
///
/// App::new()
///     .app_data(
///         bearer::Config::default()
///             .realm("Restricted area")
///             .scope("email photo"),
///     )
///     .service(web::resource("/index.html").route(web::get().to(index)));
/// ```
#[derive(Debug, Clone)]
pub struct BearerAuth(authorization::Bearer);

impl BearerAuth {
    /// Returns bearer token provided by client.
    pub fn token(&self) -> &str {
        self.0.token()
    }
}

impl FromRequest for BearerAuth {
    type Future = Ready<Result<Self, Self::Error>>;
    type Error = AuthenticationError<bearer::Bearer>;

    fn from_request(req: &HttpRequest, _payload: &mut Payload) -> <Self as FromRequest>::Future {
        let result = match req
            .headers()
            .get(authorization::Authorization::<authorization::Bearer>::name())
        {
            Some(header) => authorization::Bearer::parse(header).map_err(Some),
            None => Err(None),
        };

        ready(result.map(BearerAuth).map_err(|err| {
            let bearer = req
                .app_data::<Config>()
                .map(|config| config.0.clone())
                .unwrap_or_default();

            let auth_err = AuthenticationError::new(bearer);

            match err {
                // RFC 6750 §3.1: if the request lacks any authentication information (no
                // header, or a different scheme), respond without an error code
                None | Some(ParseError::MissingScheme) => auth_err,

                // RFC 6750 §3.1: malformed Bearer credentials are an `invalid_request`
                Some(_) => auth_err.with_error(Error::InvalidRequest),
            }
        }))
    }
}

/// Extended error customization for HTTP `Bearer` auth.
impl AuthenticationError<bearer::Bearer> {
    /// Attach `Error` to the current Authentication error.
    ///
    /// Error status code will be changed to the one provided by the `kind`
    /// Error.
    pub fn with_error(mut self, kind: Error) -> Self {
        *self.status_code_mut() = kind.status_code();
        self.challenge_mut().error = Some(kind);
        self
    }

    /// Attach error description to the current Authentication error.
    pub fn with_error_description<T>(mut self, desc: T) -> Self
    where
        T: Into<Cow<'static, str>>,
    {
        self.challenge_mut().error_description = Some(desc.into());
        self
    }

    /// Attach error URI to the current Authentication error.
    ///
    /// It is up to implementor to provide properly formed absolute URI.
    pub fn with_error_uri<T>(mut self, uri: T) -> Self
    where
        T: Into<Cow<'static, str>>,
    {
        self.challenge_mut().error_uri = Some(uri.into());
        self
    }
}

#[cfg(test)]
mod tests {
    use actix_web::{
        http::{
            header::{AUTHORIZATION, WWW_AUTHENTICATE},
            StatusCode,
        },
        test::TestRequest,
        ResponseError,
    };

    use super::*;

    /// RFC 6750 §2.1 defines `credentials = "Bearer" 1*SP b64token`, so a bare `Bearer` with no
    /// token is a malformed request. Per RFC 6750 §3.1, a malformed request is `invalid_request`
    /// and the resource server SHOULD respond with HTTP 400 (Bad Request).
    #[tokio::test(flavor = "local")]
    async fn missing_token_responds_with_400_invalid_request() {
        // `"Bearer "` is included because HTTP/1 parsers trim trailing whitespace from field
        // values, but the extractor may still see it if the header is constructed directly.
        for header in ["Bearer", "Bearer "] {
            let req = TestRequest::default()
                .insert_header((AUTHORIZATION, header))
                .to_http_request();

            let err = BearerAuth::from_request(&req, &mut Payload::None)
                .await
                .expect_err("extraction should fail when no token is provided");

            assert_eq!(
                err.status_code(),
                StatusCode::BAD_REQUEST,
                "header {header:?}: RFC 6750 §3.1 says invalid_request SHOULD be HTTP 400",
            );

            let res = err.error_response();
            let challenge = res
                .headers()
                .get(WWW_AUTHENTICATE)
                .expect("WWW-Authenticate header must be present")
                .to_str()
                .unwrap();
            assert!(
                challenge.contains(r#"error="invalid_request""#),
                "header {header:?}: expected invalid_request in challenge, got {challenge:?}",
            );
        }
    }

    /// Per RFC 6750 §3.1, a request lacking any authentication information (no header, or a
    /// different scheme) gets a 401 without an error code.
    #[tokio::test(flavor = "local")]
    async fn no_bearer_credentials_responds_with_401_without_error() {
        for header in [None, Some("Basic Zm9vOmJhcg=="), Some("Basic")] {
            let mut req = TestRequest::default();
            if let Some(header) = header {
                req = req.insert_header((AUTHORIZATION, header));
            }
            let req = req.to_http_request();

            let err = BearerAuth::from_request(&req, &mut Payload::None)
                .await
                .expect_err("extraction should fail without Bearer credentials");

            assert_eq!(
                err.status_code(),
                StatusCode::UNAUTHORIZED,
                "header {header:?}"
            );

            let res = err.error_response();
            let challenge = res
                .headers()
                .get(WWW_AUTHENTICATE)
                .expect("WWW-Authenticate header must be present")
                .to_str()
                .unwrap();
            assert!(
                !challenge.contains("error="),
                "header {header:?}: expected no error code, got {challenge:?}",
            );
        }
    }

    #[tokio::test(flavor = "local")]
    async fn valid_token_is_extracted() {
        let req = TestRequest::default()
            .insert_header((AUTHORIZATION, "Bearer mF_9.B5f-4.1JqM"))
            .to_http_request();

        let auth = BearerAuth::from_request(&req, &mut Payload::None)
            .await
            .unwrap();

        assert_eq!(auth.token(), "mF_9.B5f-4.1JqM");
    }
}
