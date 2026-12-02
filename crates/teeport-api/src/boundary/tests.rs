use super::*;

fn head(method: &str, path: &str, extra: &str) -> Vec<u8> {
    format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n{extra}\r\n").into_bytes()
}
fn audit(raw: &[u8]) -> Result<AuditedHead, Error> {
    validate_head(
        raw,
        "127.0.0.1:8787".parse().unwrap(),
        "127.0.0.2:40000".parse().unwrap(),
        &Limits::default(),
    )
}
fn fails(raw: &[u8], expected: Error) {
    assert!(matches!(audit(raw),Err(e) if e == expected));
}

#[test]
fn exact_routes_methods_and_validation_order() {
    for (path, endpoint) in [
        ("/healthz", Endpoint::Health),
        ("/readyz", Endpoint::Ready),
        ("/v1/models", Endpoint::Models),
        ("/v1/chat/completions", Endpoint::Chat),
    ] {
        assert_eq!(Endpoint::for_path(path), Some(endpoint));
        for method in ["GET", "POST", "OPTIONS", "HEAD", "PUT", "DELETE", "get"] {
            if method != endpoint.allow() {
                fails(
                    &head(method, path, "Authorization: secret-invalid\r\n"),
                    Error::MethodNotAllowed,
                );
            }
        }
    }
    for path in [
        "/",
        "/healthz/",
        "/v1/models/x",
        "/v1/responses",
        "/v1/embeddings",
    ] {
        fails(
            &head("OPTIONS", path, "Authorization: invalid\r\n"),
            Error::NotFound,
        );
    }
    fails(
        &head("GET", "/v1/models", "Accept: text/plain\r\n"),
        Error::NotAcceptable,
    );
    fails(
        &head("POST", "/v1/chat/completions", "Content-Length: 0\r\n"),
        Error::UnsupportedMediaType,
    );
    fails(
        &head(
            "GET",
            "/v1/models",
            "Origin: null\r\nAuthorization: bad\r\n",
        ),
        Error::OriginRejected,
    );
}

#[test]
fn numeric_listener_peer_and_exact_host() {
    let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::LOCALHOST,
        8787,
        0,
        1,
    ));
    assert!(matches!(
        validate_head(
            b"GET /healthz HTTP/1.1\r\nHost: [::1%1]:8787\r\n\r\n",
            scoped,
            "[::1]:1".parse().unwrap(),
            &Limits::default()
        ),
        Err(Error::HostRejected)
    ));
    for host in [
        "localhost:8787",
        "127.0.0.1",
        "127.0.0.1:80",
        "127.0.0.1:08787",
        "127.0.0.1:8787.evil",
        "127.000.0.1:8787",
        "2130706433:8787",
        "127.0.0.1:8787,127.0.0.1:8787",
        "[::ffff:127.0.0.1]:8787",
        "evil:8787",
    ] {
        fails(
            format!("GET /healthz HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes(),
            Error::HostRejected,
        );
    }
    fails(b"GET /healthz HTTP/1.1\r\n\r\n", Error::HostRejected);
    fails(
        &head("GET", "/healthz", "hOsT: 127.0.0.1:8787\r\n"),
        Error::HostRejected,
    );
    for (listener, peer) in [
        ("0.0.0.0:8787", "127.0.0.1:1"),
        ("192.168.1.1:8787", "127.0.0.1:1"),
        ("[::]:8787", "[::1]:1"),
        ("[::ffff:127.0.0.1]:8787", "[::1]:1"),
        ("127.0.0.1:8787", "192.168.1.1:1"),
        ("127.0.0.1:0", "127.0.0.1:1"),
    ] {
        assert!(validate_head(
            &head("GET", "/healthz", ""),
            listener.parse().unwrap(),
            peer.parse().unwrap(),
            &Limits::default()
        )
        .is_err());
    }
    assert!(validate_head(
        b"GET /healthz HTTP/1.1\r\nHost: [::1]:8787\r\n\r\n",
        "[::1]:8787".parse().unwrap(),
        "[::1]:1".parse().unwrap(),
        &Limits::default()
    )
    .is_ok());
}

#[test]
fn rejects_every_origin_before_credentials_without_cors() {
    for origin in [
        "null",
        "https://example.com",
        "http://127.0.0.1:8787",
        "",
        "null, null",
    ] {
        fails(
            &head(
                "GET",
                "/v1/models",
                &format!("oRiGiN: {origin}\r\nAuthorization: Bearer \r\n"),
            ),
            Error::OriginRejected,
        );
    }
    fails(
        &head("GET", "/healthz", "Origin: null\r\nOrigin: null\r\n"),
        Error::OriginRejected,
    );
}

#[test]
fn rejects_ambiguous_framing_before_http_engine() {
    for extra in [
        "Transfer-Encoding: chunked\r\n",
        "Transfer-Encoding: identity\r\n",
        "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
        "Transfer-Encoding: chunked\r\nContent-Length: 0\r\n",
        "Content-Length: 0\r\ncontent-length: 0\r\n",
        "Content-Length: 0, 0\r\n",
        "Content-Length: +0\r\n",
        "Content-Length: -1\r\n",
        "Content-Length: 18446744073709551616\r\n",
        "Content-Length: \r\n",
        "Content-Length: 1 0\r\n",
        "Trailer: X-Canary\r\n",
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Connection: keep-alive, upgrade\r\n",
        "Expect: 100-continue\r\n",
        "Forwarded: host=evil\r\n",
        "X-Forwarded-Host: evil\r\n",
        "X-Forwarded-For: 127.0.0.1\r\n",
        "X-Forwarded-Proto: https\r\n",
    ] {
        fails(&head("GET", "/healthz", extra), Error::InvalidRequest);
    }
    fails(
        &head("GET", "/healthz", "Content-Length: 1\r\n"),
        Error::InvalidRequest,
    );
}

#[test]
fn raw_head_syntax_and_targets_never_normalize() {
    for raw in [
        "GET /healthz HTTP/1.0\r\nHost: 127.0.0.1:8787\r\n\r\n",
        "GET  /healthz HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n",
        "GET /healthz HTTP/1.1\nHost: 127.0.0.1:8787\n\n",
        "GET /healthz HTTP/1.1\r\n Host: 127.0.0.1:8787\r\n\r\n",
        "GET /healthz HTTP/1.1\r\nHost : 127.0.0.1:8787\r\n\r\n",
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nX: a\r\n b\r\n\r\n",
    ] {
        fails(raw.as_bytes(), Error::InvalidRequest);
    }
    for target in [
        "http://127.0.0.1:8787/healthz",
        "//healthz",
        "/healthz?",
        "/healthz?a=b",
        "/%68ealthz",
        "/healthz%2f",
        "/healthz%",
        "/healthz#fragment",
        "/healthz\\x",
        "*",
    ] {
        fails(&head("GET", target, ""), Error::InvalidRequest);
    }
    let mut appended = head("GET", "/healthz", "");
    appended.extend_from_slice(b"GET /healthz HTTP/1.1\r\n\r\n");
    fails(&appended, Error::InvalidRequest);
    for b in [0u8, 10, 13, 31, 127, 128, 255] {
        let mut raw = head("GET", "/healthz", "X: abc\r\n");
        let n = raw.iter().position(|b| *b == b'a').unwrap();
        raw[n] = b;
        assert!(audit(&raw).is_err());
    }
}

#[test]
fn protected_credentials_are_exact_request_scoped_visible_ascii() {
    fails(&head("GET", "/v1/models", ""), Error::MissingCredential);
    for auth in [
        "",
        "Basic key",
        "Bearer",
        "Bearer ",
        "Bearer  key",
        "Bearer key ",
        "Bearer a,b",
        "Bearer a b",
        "bearer key,key",
        "Bearer key\t",
    ] {
        assert!(audit(&head(
            "GET",
            "/v1/models",
            &format!("Authorization: {auth}\r\n")
        ))
        .is_err());
    }
    fails(
        &head(
            "GET",
            "/v1/models",
            "Authorization: Bearer a\r\nauthorization: Bearer b\r\n",
        ),
        Error::InvalidCredential,
    );
    let mut a = audit(&head(
        "GET",
        "/v1/models",
        "Authorization: bEaReR canary_A\r\n",
    ))
    .unwrap();
    let mut b = audit(&head(
        "GET",
        "/v1/models",
        "Authorization: Bearer canary_B\r\n",
    ))
    .unwrap();
    let a = a.take_credential().unwrap();
    let b = b.take_credential().unwrap();
    a.with_venice_credential(|key| assert_eq!(key, b"canary_A"));
    b.with_venice_credential(|key| assert_eq!(key, b"canary_B"));
    for length in [4095, 4096, 4097] {
        let raw = head(
            "GET",
            "/v1/models",
            &format!("Authorization: Bearer {}\r\n", "k".repeat(length)),
        );
        assert_eq!(audit(&raw).is_ok(), length <= 4096);
    }
    for auth in [
        "Bearer a\tb",
        "Bearer key\t",
        "Bearer\tkey",
        "Bearer key,other",
    ] {
        fails(
            &head("GET", "/v1/models", &format!("Authorization: {auth}\r\n")),
            Error::InvalidCredential,
        );
    }
    for path in ["/healthz", "/readyz"] {
        let mut h = audit(&head(
            "GET",
            path,
            "Authorization: deliberately-invalid\r\n",
        ))
        .unwrap();
        assert!(h.take_credential().is_none());
    }
}

#[test]
fn content_type_encoding_and_finite_head_bounds() {
    for ct in [
        "application/json",
        "Application/JSON; Charset=UTF-8",
        "application/json; charset = utf-8",
        "application/json; charset=\"utf-8\"",
    ] {
        assert!(audit(&head(
            "POST",
            "/v1/chat/completions",
            &format!("Content-Type: {ct}\r\nContent-Length: 0\r\nAuthorization: Bearer k\r\n")
        ))
        .is_ok());
    }
    for ct in [
        "text/json",
        "application/json; charset=latin1",
        "application/json; x=1",
        "application/json; charset=utf-8; charset=utf-8",
        "multipart/form-data",
        "application/json, application/json",
    ] {
        fails(
            &head(
                "POST",
                "/v1/chat/completions",
                &format!("Content-Type: {ct}\r\nContent-Length: 0\r\n"),
            ),
            Error::UnsupportedMediaType,
        );
    }
    for ce in ["gzip", "br", "identity, identity"] {
        fails(
            &head("GET", "/healthz", &format!("Content-Encoding: {ce}\r\n")),
            Error::UnsupportedMediaType,
        );
    }
    let raw = head("GET", "/healthz", "");
    let mut limits = Limits {
        header_bytes: raw.len() as u64,
        credential_bytes: 1,
        ..Limits::default()
    };
    assert!(validate_head(
        &raw,
        "127.0.0.1:8787".parse().unwrap(),
        "127.0.0.1:1".parse().unwrap(),
        &limits
    )
    .is_ok());
    limits.header_bytes -= 1;
    assert!(matches!(
        validate_head(
            &raw,
            "127.0.0.1:8787".parse().unwrap(),
            "127.0.0.1:1".parse().unwrap(),
            &limits
        ),
        Err(Error::HeadersTooLarge)
    ));
    fails(
        &head("GET", "/healthz", &"X: a\r\n".repeat(64)),
        Error::HeadersTooLarge,
    );
    fails(
        &head("GET", "/healthz", "Content-Length: 2097153\r\n"),
        Error::RequestTooLarge,
    );
}

#[test]
fn accept_quality_precedence_and_strict_ranges() {
    for accept in [
        "*/*",
        "application/*",
        "application/json",
        "text/plain;q=0.5, application/json;q=0.001",
        "*/*;q=0, application/json;q=1",
        "application/json;q=0.000, text/event-stream;q=0.5",
    ] {
        let path = if accept.contains("text/event-stream") {
            "/v1/chat/completions"
        } else {
            "/healthz"
        };
        let method = if path.contains("chat") { "POST" } else { "GET" };
        let framing = if method == "POST" {
            "Content-Type: application/json\r\nContent-Length: 0\r\nAuthorization: Bearer k\r\n"
        } else {
            ""
        };
        assert!(audit(&head(
            method,
            path,
            &format!("Accept: {accept}\r\n{framing}")
        ))
        .is_ok());
    }
    for accept in [
        "",
        "text/plain",
        "application/json;q=0, */*;q=1",
        "application/*;q=0, */*;q=1",
        "*/json",
        "application/j*",
        "application/json;q=1.001",
        "application/json;q=-1",
        "application/json;q=.5",
        "application/json;q=0.0001",
        "application/json;q=NaN",
        "application/json;q=0.5;q=1",
        "application/json;x=1",
        "application/json, application/json",
        "application/json,",
        "application/json;q=2",
    ] {
        fails(
            &head("GET", "/healthz", &format!("Accept: {accept}\r\n")),
            Error::NotAcceptable,
        );
    }
    fails(
        &head("GET", "/healthz", "Accept: */*\r\nAccept: */*\r\n"),
        Error::InvalidRequest,
    );
}

#[test]
fn body_uses_codec_nested_rejections_and_negotiates_selected_mode() {
    for stream in [false, true] {
        for accept in ["application/json", "text/event-stream", "*/*"] {
            let body = format!(
                r#"{{"model":"synthetic","messages":[{{"role":"user","content":"canary"}}],"stream":{stream}}}"#
            );
            let h = audit(&head("POST","/v1/chat/completions",&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\nAccept: {accept}\r\nAuthorization: Bearer k\r\n",body.len()))).unwrap();
            let result = h.parse_chat(
                RequestBody::new(body.into_bytes(), &Limits::default()).unwrap(),
                Limits::default(),
            );
            let expected = accept == "*/*"
                || if stream {
                    accept == "text/event-stream"
                } else {
                    accept == "application/json"
                };
            assert_eq!(result.is_ok(), expected);
        }
    }
    for body in [
        r#"{"model":"m","messages":[{"role":"user","content":"x","nested_canary":true}]}"#,
        r#"{"model":"m","model":"m","messages":[{"role":"user","content":"x"}]}"#,
        r#"{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"x","unknown":1}]}]}"#,
        r#"{"model":"m","messages":[{"role":"user","content":"x"}],"max_completion_tokens":1}"#,
    ] {
        let h = audit(&head("POST","/v1/chat/completions",&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nAuthorization: Bearer k\r\n",body.len()))).unwrap();
        assert!(h
            .parse_chat(
                RequestBody::new(body.as_bytes().to_vec(), &Limits::default()).unwrap(),
                Limits::default()
            )
            .is_err());
    }
}

#[test]
fn eligible_models_only_no_catalog_or_admission_inference() {
    let aliases = ModelAliases::default();
    assert_eq!(
        aliases.require("catalog-model"),
        Err(Error::ModelNotAvailable)
    );
    let aliases = ModelAliases::from_policy_eligible(vec!["reviewed".into()]).unwrap();
    assert_eq!(aliases.require("reviewed"), Ok(()));
    assert_eq!(
        aliases.require("reviewed-suffix"),
        Err(Error::ModelNotAvailable)
    );
    assert!(ModelAliases::from_policy_eligible(vec!["a".into(), "a".into()]).is_err());
}
