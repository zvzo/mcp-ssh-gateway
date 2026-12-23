
    use super::*;

    #[test]
    fn cookie_helpers() {
        assert_eq!(cookie_value(&HeaderMap::new(), SESSION_COOKIE), None);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_static("foo=bar; smg_session=abc123; other=1"),
        );
        assert_eq!(cookie_value(&headers, SESSION_COOKIE).as_deref(), Some("abc123"));
    }

