
    use super::*;

    fn base_host_input() -> HostInput {
        HostInput {
            environment_id: "env-1".into(),
            name: "web-1".into(),
            host: "10.0.0.1".into(),
            port: None,
            username: "root".into(),
            auth_type: AuthType::Password,
            password: Some("pw".into()),
            private_key: None,
            passphrase: None,
            clear_passphrase: false,
            host_key_policy: None,
            host_key_fingerprint: None,
            keepalive_interval_secs: None,
            keepalive_max_missed: None,
            connect_timeout_secs: None,
            max_sessions: None,
            auto_connect: None,
            enabled: None,
            description: None,
        }
    }

    #[test]
    fn host_defaults_are_applied() {
        let v = base_host_input().validate().unwrap();
        assert_eq!(v.port, 22);
        assert_eq!(v.keepalive_interval_secs, 30);
        assert_eq!(v.keepalive_max_missed, 3);
        assert_eq!(v.connect_timeout_secs, 10);
        assert_eq!(v.max_sessions, 4);
        assert!(v.auto_connect);
        assert!(v.enabled);
        assert_eq!(v.host_key_policy, HostKeyPolicy::AcceptNew);
    }

    #[test]
    fn host_rejects_bad_values() {
        let mut input = base_host_input();
        input.name = "bad name".into();
        assert!(input.validate().is_err());

        let mut input = base_host_input();
        input.keepalive_interval_secs = Some(0);
        assert!(input.validate().is_err());

        let mut input = base_host_input();
        input.port = Some(0);
        assert!(input.validate().is_err());

        let mut input = base_host_input();
        input.host = "a b".into();
        assert!(input.validate().is_err());
    }

    #[test]
    fn fingerprint_is_normalized() {
        let mut input = base_host_input();
        input.host_key_fingerprint = Some("256 SHA256:abcDEF root@host (ED25519)".into());
        let v = input.validate().unwrap();
        assert_eq!(v.host_key_fingerprint.as_deref(), Some("SHA256:abcDEF"));
        assert!(v.fingerprint_supplied);
    }

    #[test]
    fn empty_password_becomes_none() {
        let mut input = base_host_input();
        input.password = Some(String::new());
        let v = input.validate().unwrap();
        assert!(v.password.is_none());
    }

