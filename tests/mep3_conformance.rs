//! Clean-room MEP-3 Section 7 conformance tests: NDJSON vectors, fail-closed
//! `need` capability gating, constant-time token verification, 16 KiB cap,
//! loopback enforcement, live host <-> controller roundtrips (both topologies),
//! and C-API FFI roundtrip.

use melee_handoff::{
    Ack, AckCode, Capability, ClientInfo, Command, Descriptor, Error, HandoffAction, HandoffEndpoint, HandoffEvent,
    HandoffMessage, PROTOCOL_VERSION, PlayerKind, ResumeToken, RoomRole, SCHEMA, Transport, check_needs,
    constant_time_eq, decode_line, encode_line, is_loopback_address, parse_handoff_env, validate_action,
};

#[test]
fn mep3_section_7_valid_conformance_vectors() {
    // 1. hello (without optional pid — backwards-compatible with v0.1.0)
    let hello_line = r#"{"schema":"mep.handoff/1","type":"hello","protocol_version":1,"token":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","client":{"name":"example-host","version":"1.0.0"},"capabilities":["focus","quit","load_replay","replay_takeover","load_savestate","start_match","join_room","resume","set_online"]}"#;
    let msg = decode_line(hello_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Hello(h)
            if h.protocol_version == 1
                && h.client.name == "example-host"
                && h.capabilities.len() == 9
                && h.pid.is_none()
    ));
    let reencoded_hello = encode_line(&msg).unwrap();
    assert!(!reencoded_hello.contains("\"pid\""));
    assert_eq!(decode_line(&reencoded_hello).unwrap(), msg);

    // 2. command (focus)
    let focus_line =
        r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-1","need":["focus"],"action":{"kind":"focus"}}"#;
    let msg = decode_line(focus_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Command(c) if c.id == "cmd-1" && c.action == HandoffAction::Focus
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 3. command (quit)
    let quit_line =
        r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-2","need":["quit"],"action":{"kind":"quit"}}"#;
    let msg = decode_line(quit_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Command(c) if c.id == "cmd-2" && c.action == HandoffAction::Quit
    ));

    // 4. command (load_replay with replay@frame + takeover)
    let replay_line = r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-3","need":["load_replay","replay_takeover"],"action":{"kind":"load_replay","path":"/replays/battlefield-g1.slp","start_frame":1200,"takeover_frame":1320,"takeover_port":1}}"#;
    let msg = decode_line(replay_line).unwrap();
    match &msg {
        HandoffMessage::Command(c) => {
            assert_eq!(c.id, "cmd-3");
            assert_eq!(c.need, vec![Capability::LoadReplay, Capability::ReplayTakeover]);
            assert!(validate_action(&c.action).is_ok());
            assert!(matches!(
                &c.action,
                HandoffAction::LoadReplay {
                    path,
                    start_frame: Some(1200),
                    takeover_frame: Some(1320),
                    takeover_port: Some(1),
                } if path == "/replays/battlefield-g1.slp"
            ));
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 5. command (load_savestate)
    let savestate_line = r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-4","need":["load_savestate"],"action":{"kind":"load_savestate","path":"/scenarios/edgeguard-fox.state"}}"#;
    let msg = decode_line(savestate_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Command(c) if matches!(&c.action, HandoffAction::LoadSavestate { path } if path == "/scenarios/edgeguard-fox.state")
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 6. command (start_match)
    let match_line = r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-5","need":["start_match"],"action":{"kind":"start_match","stage":{"id":31,"slug":"battlefield"},"players":[{"port":1,"kind":"human","character_id":2,"character_slug":"fox","costume":0,"team":0,"tag":"P1"},{"port":2,"kind":"cpu","character_id":20,"character_slug":"falco","costume":1,"team":1,"cpu_level":7}],"rules":{"match_kind":"stock","stocks":4,"time_limit_secs":480,"teams":false,"pause":false}}}"#;
    let msg = decode_line(match_line).unwrap();
    match &msg {
        HandoffMessage::Command(c) => {
            assert!(validate_action(&c.action).is_ok());
            match &c.action {
                HandoffAction::StartMatch { stage, players, rules } => {
                    assert_eq!(stage.id, Some(31));
                    assert_eq!(stage.slug.as_deref(), Some("battlefield"));
                    assert_eq!(players.len(), 2);
                    assert_eq!(players[0].kind, PlayerKind::Human);
                    assert_eq!(players[1].kind, PlayerKind::Cpu);
                    assert_eq!(players[1].cpu_level, Some(7));
                    assert_eq!(rules.stocks, Some(4));
                    assert_eq!(rules.time_limit_secs, Some(480));
                }
                other => panic!("unexpected action: {other:?}"),
            }
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 7. command (join_room)
    let room_line = r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-6","need":["join_room"],"action":{"kind":"join_room","room_id":"ABCD-1234","role":"player","endpoint":"wss://relay.example.invalid/rooms"}}"#;
    let msg = decode_line(room_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Command(c) if matches!(
            &c.action,
            HandoffAction::JoinRoom { room_id, role: RoomRole::Player, endpoint: Some(ep) }
                if room_id == "ABCD-1234" && ep == "wss://relay.example.invalid/rooms"
        )
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 8. command (resume)
    let resume_line = r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-7","need":["resume"],"action":{"kind":"resume","resume_token":"rt_0194f2a8c9d0"}}"#;
    let msg = decode_line(resume_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Command(c) if matches!(
            &c.action,
            HandoffAction::Resume { resume_token } if resume_token.as_str() == "rt_0194f2a8c9d0"
        )
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 9. command (set_online)
    let online_line = r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-8","need":["set_online"],"action":{"kind":"set_online","state":"searching","queue":"unranked"}}"#;
    let msg = decode_line(online_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Command(c) if matches!(
            &c.action,
            HandoffAction::SetOnline { state, queue: Some(q) } if state == "searching" && q == "unranked"
        )
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 10. ack (success with resume_token)
    let ack_ok_line = r#"{"schema":"mep.handoff/1","type":"ack","id":"cmd-3","ok":true,"code":"ok","message":"replay loaded","resume_token":"rt_0194f2a8c9d0"}"#;
    let msg = decode_line(ack_ok_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Ack(a)
            if a.ok && a.code == AckCode::Ok && a.resume_token.as_ref().map(ResumeToken::as_str) == Some("rt_0194f2a8c9d0")
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 11. ack (unsupported_need)
    let ack_err_line = r#"{"schema":"mep.handoff/1","type":"ack","id":"cmd-99","ok":false,"code":"unsupported_need","message":"unsupported capabilities: org.example.future"}"#;
    let msg = decode_line(ack_err_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Ack(a) if !a.ok && a.code == AckCode::UnsupportedNeed
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // 12. Forward-compatible unknown action + need (parses so host can fail-closed on `need`)
    let future_line = r#"{"schema":"mep.handoff/1","type":"command","id":"cmd-99","need":["org.example.future"],"action":{"kind":"future_scenario","param":42}}"#;
    let msg = decode_line(future_line).unwrap();
    match msg {
        HandoffMessage::Command(c) => {
            assert_eq!(c.need, vec![Capability::Other("org.example.future".into())]);
            assert!(matches!(c.action, HandoffAction::Unknown { ref kind, .. } if kind == "future_scenario"));
            let supported = vec![Capability::Focus, Capability::LoadReplay];
            let missing = check_needs(&c.need, &supported).unwrap_err();
            assert_eq!(missing, vec![Capability::Other("org.example.future".into())]);
        }
        other => panic!("unexpected: {other:?}"),
    }

    // 13. hello with optional pid
    let hello_pid_line = r#"{"schema":"mep.handoff/1","type":"hello","protocol_version":1,"token":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","client":{"name":"example-host","version":"1.0.0"},"capabilities":["focus","quit"],"pid":48120}"#;
    let msg = decode_line(hello_pid_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Hello(h) if h.pid == Some(48120) && h.capabilities.len() == 2
    ));
    let encoded_pid = encode_line(&msg).unwrap();
    assert!(encoded_pid.contains("\"pid\":48120"));
    assert_eq!(decode_line(&encoded_pid).unwrap(), msg);

    // 14. event (host -> authenticated controller)
    let event_line =
        r#"{"schema":"mep.handoff/1","type":"event","event":"restarting","data":{"resume_token":"rt_0194f2a8c9d0"}}"#;
    let msg = decode_line(event_line).unwrap();
    assert!(matches!(
        &msg,
        HandoffMessage::Event(ev)
            if ev.event == "restarting"
                && ev.data.get("resume_token").and_then(|v| v.as_str()) == Some("rt_0194f2a8c9d0")
    ));
    assert_eq!(decode_line(&encode_line(&msg).unwrap()).unwrap(), msg);

    // Event with omitted `data` defaults to empty JSON object `{}`.
    let minimal_event = r#"{"schema":"mep.handoff/1","type":"event","event":"x.example.ping"}"#;
    let msg = decode_line(minimal_event).unwrap();
    assert_eq!(
        msg,
        HandoffMessage::Event(HandoffEvent::new("x.example.ping", serde_json::json!({})).unwrap())
    );
}

#[test]
fn mep3_section_7_rejection_vectors() {
    // 1. Wrong schema
    let bad_schema =
        r#"{"schema":"mep.handoff/2","type":"command","id":"cmd-bad","need":[],"action":{"kind":"focus"}}"#;
    assert!(matches!(decode_line(bad_schema), Err(Error::Protocol(_))));

    // 2. Unsupported protocol_version
    let bad_ver = r#"{"schema":"mep.handoff/1","type":"hello","protocol_version":2,"token":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","client":{"name":"h","version":"1.0"},"capabilities":[]}"#;
    assert!(matches!(decode_line(bad_ver), Err(Error::Protocol(_))));

    // 3. Empty or whitespace token
    let empty_tok = r#"{"schema":"mep.handoff/1","type":"hello","protocol_version":1,"token":"","client":{"name":"h","version":"1.0"},"capabilities":[]}"#;
    assert!(matches!(decode_line(empty_tok), Err(Error::Protocol(_))));
    let ws_tok = r#"{"schema":"mep.handoff/1","type":"hello","protocol_version":1,"token":"abc def","client":{"name":"h","version":"1.0"},"capabilities":[]}"#;
    assert!(matches!(decode_line(ws_tok), Err(Error::Protocol(_))));

    // 4. Inconsistent ack + Ack::err invariant coercion + direct Command roundtrip
    let bad_ack_1 =
        r#"{"schema":"mep.handoff/1","type":"ack","id":"cmd-1","ok":true,"code":"rejected","message":"inconsistent"}"#;
    assert!(matches!(decode_line(bad_ack_1), Err(Error::Protocol(_))));
    let bad_ack_2 = r#"{"schema":"mep.handoff/1","type":"ack","id":"cmd-1","ok":false,"code":"ok"}"#;
    assert!(matches!(decode_line(bad_ack_2), Err(Error::Protocol(_))));
    let coerced = Ack::err("cmd-1", AckCode::Ok, Some("coerced"));
    assert!(!coerced.ok);
    assert_eq!(coerced.code, AckCode::Internal);
    assert!(coerced.validate().is_ok());
    let direct_cmd = Command {
        id: "cmd-direct".into(),
        need: vec![Capability::Focus],
        action: HandoffAction::Focus,
    };
    let enc = encode_line(&HandoffMessage::Command(direct_cmd.clone())).unwrap();
    assert_eq!(decode_line(&enc).unwrap(), HandoffMessage::Command(direct_cmd));

    // 5. >16 KiB line rejected
    let huge = format!(
        r#"{{"schema":"mep.handoff/1","type":"ack","id":"cmd-1","ok":true,"code":"ok","message":"{}"}}"#,
        "a".repeat(melee_handoff::MAX_LINE_BYTES)
    );
    assert!(matches!(decode_line(&huge), Err(Error::LineTooLong { .. })));

    // 6. Non-loopback endpoints rejected (env + descriptor)
    let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    assert!(matches!(
        parse_handoff_env(&format!("tcp://192.168.1.50:9000#{tok}")),
        Err(Error::NonLoopback(_))
    ));
    assert!(matches!(
        parse_handoff_env(&format!("0.0.0.0:9000:{tok}")),
        Err(Error::NonLoopback(_))
    ));
    assert!(!is_loopback_address("192.168.1.50:9000"));
    assert!(!is_loopback_address("127.0.0.1:0"));
    assert!(is_loopback_address("127.0.0.1:45123"));
    assert!(is_loopback_address("[::1]:45123"));

    let ok_tcp = parse_handoff_env(&format!("tcp://127.0.0.1:45123#{tok}")).unwrap();
    assert!(matches!(ok_tcp.endpoint, HandoffEndpoint::Tcp(a) if a.port() == 45123));
    let ok_shorthand = parse_handoff_env(&format!("127.0.0.1:45123:{tok}")).unwrap();
    assert_eq!(ok_shorthand, ok_tcp);
    let ok_unix = parse_handoff_env(&format!("unix:///tmp/test.sock#{tok}")).unwrap();
    assert!(matches!(ok_unix.endpoint, HandoffEndpoint::Unix(p) if p == "/tmp/test.sock"));

    let bad_desc = Descriptor {
        schema: SCHEMA.into(),
        protocol_version: PROTOCOL_VERSION,
        pid: 1,
        started_at_ms: 1,
        client: ClientInfo {
            name: "host".into(),
            version: "1.0.0".into(),
        },
        capabilities: vec![Capability::Focus],
        transport: Transport {
            unix: None,
            tcp: Some("10.0.0.5:45123".into()),
        },
        token: tok.into(),
    };
    assert!(matches!(bad_desc.validate(), Err(Error::NonLoopback(_))));

    // Constant-time compare
    assert!(constant_time_eq(tok.as_bytes(), tok.as_bytes()));
    assert!(!constant_time_eq(tok.as_bytes(), b"wrong"));
    let mut one_bit_diff = tok.as_bytes().to_vec();
    one_bit_diff[63] ^= 1;
    assert!(!constant_time_eq(tok.as_bytes(), &one_bit_diff));

    // Invalid action args
    assert!(
        validate_action(&HandoffAction::LoadReplay {
            path: "/tmp/a.slp".into(),
            start_frame: None,
            takeover_frame: Some(10),
            takeover_port: Some(0),
        })
        .is_err()
    );
    assert!(validate_action(&HandoffAction::LoadSavestate { path: "".into() }).is_err());

    // 9. Invalid event kinds rejected (empty, whitespace, >128 bytes, non-ASCII)
    assert!(matches!(
        decode_line(r#"{"schema":"mep.handoff/1","type":"event","event":"","data":{}}"#),
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        decode_line(r#"{"schema":"mep.handoff/1","type":"event","event":"bad event","data":{}}"#),
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        HandoffEvent::new("a".repeat(129), serde_json::json!({})),
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        HandoffEvent::new("event\u{00e9}", serde_json::json!({})),
        Err(Error::Protocol(_))
    ));
    assert!(HandoffEvent::new("a".repeat(128), serde_json::json!({"ok": true})).is_ok());
}

#[cfg(feature = "transport")]
#[test]
fn live_host_listening_roundtrip_auth_and_fail_closed_need() {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpStream;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;
    use std::time::Duration;

    use melee_handoff::{HandoffController, HandoffHost, TOKEN_HEX_LEN, discover_hosts_in};

    let dir = tempfile::tempdir().unwrap();
    let host_info = ClientInfo {
        name: "test-host".into(),
        version: "0.1.0".into(),
    };
    let caps = vec![
        Capability::Focus,
        Capability::LoadReplay,
        Capability::ReplayTakeover,
        Capability::Resume,
    ];
    let mut host = HandoffHost::bind_tcp_in(dir.path(), host_info, caps).unwrap();
    assert_eq!(host.token().len(), TOKEN_HEX_LEN);
    let addr = host.local_addr().unwrap();

    // Descriptor discovery works and cleans up on drop.
    let found = discover_hosts_in(dir.path()).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].pid, std::process::id());
    let desc = found[0].clone();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let host_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            host.poll();
            while let Some(pending) = host.next_command() {
                match pending.command.action {
                    HandoffAction::LoadReplay {
                        path,
                        start_frame,
                        takeover_frame,
                        takeover_port,
                    } => {
                        assert_eq!(path, "/replays/g1.slp");
                        assert_eq!(start_frame, Some(600));
                        assert_eq!(takeover_frame, Some(660));
                        assert_eq!(takeover_port, Some(2));
                        let rt = ResumeToken::new("rt_replay_600").unwrap();
                        host.send_ack(pending.conn_id, Ack::ok(pending.command.id, Some("loaded"), Some(rt)))
                            .unwrap();
                    }
                    HandoffAction::Resume { resume_token } => {
                        assert_eq!(resume_token.as_str(), "rt_replay_600");
                        host.send_ack(pending.conn_id, Ack::ok(pending.command.id, Some("resumed"), None))
                            .unwrap();
                    }
                    _ => {
                        host.send_ack(
                            pending.conn_id,
                            Ack::err(pending.command.id, AckCode::Rejected, Some("unexpected")),
                        )
                        .unwrap();
                    }
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
        host
    });

    // 1. Unauthorized controller (wrong token) MUST receive AckCode::Unauthorized and be disconnected.
    {
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let bad_hello = r#"{"schema":"mep.handoff/1","type":"hello","protocol_version":1,"token":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","client":{"name":"attacker","version":"0.0"},"capabilities":[]}"#;
        writeln!(raw, "{bad_hello}").unwrap();
        let mut reader = BufReader::new(raw);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let reply = decode_line(&line).unwrap();
        assert!(matches!(
            reply,
            HandoffMessage::Ack(a) if !a.ok && a.code == AckCode::Unauthorized
        ));
    }

    // 2. Unauthenticated command before hello MUST receive AckCode::Unauthorized.
    {
        let mut raw = TcpStream::connect(addr).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let pre_auth_cmd =
            r#"{"schema":"mep.handoff/1","type":"command","id":"sneak-1","need":["focus"],"action":{"kind":"focus"}}"#;
        writeln!(raw, "{pre_auth_cmd}").unwrap();
        let mut reader = BufReader::new(raw);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let reply = decode_line(&line).unwrap();
        assert!(matches!(
            reply,
            HandoffMessage::Ack(a) if a.id == "sneak-1" && !a.ok && a.code == AckCode::Unauthorized
        ));
    }

    // 3. Authenticated controller connects via descriptor, tests fail-closed `need`, then valid commands.
    let mut ctrl = HandoffController::connect_descriptor(
        &desc,
        ClientInfo {
            name: "test-launcher".into(),
            version: "1.0.0".into(),
        },
    )
    .unwrap();
    assert!(ctrl.supports(&Capability::LoadReplay));
    assert!(!ctrl.supports(&Capability::Quit));

    // Unsupported `need` fails closed automatically inside HandoffHost!
    let ack_need = ctrl
        .send_command(&Command {
            id: "cmd-bad-need".into(),
            need: vec![Capability::Other("org.example.future".into())],
            action: HandoffAction::Unknown {
                kind: "future_action".into(),
                raw: serde_json::json!({"kind": "future_action"}),
            },
        })
        .unwrap();
    assert!(!ack_need.ok);
    assert_eq!(ack_need.id, "cmd-bad-need");
    assert_eq!(ack_need.code, AckCode::UnsupportedNeed);

    // Valid load_replay command returns ok + resume_token.
    let ack_replay = ctrl
        .send_command(&Command {
            id: "cmd-replay".into(),
            need: vec![Capability::LoadReplay, Capability::ReplayTakeover],
            action: HandoffAction::LoadReplay {
                path: "/replays/g1.slp".into(),
                start_frame: Some(600),
                takeover_frame: Some(660),
                takeover_port: Some(2),
            },
        })
        .unwrap();
    assert!(ack_replay.ok);
    assert_eq!(ack_replay.code, AckCode::Ok);
    let rt = ack_replay.resume_token.unwrap();
    assert_eq!(rt.as_str(), "rt_replay_600");

    // Resume using the returned opaque resume_token.
    let ack_resume = ctrl
        .send_command(&Command {
            id: "cmd-resume".into(),
            need: vec![Capability::Resume],
            action: HandoffAction::Resume { resume_token: rt },
        })
        .unwrap();
    assert!(ack_resume.ok);
    assert_eq!(ack_resume.code, AckCode::Ok);

    drop(ctrl);
    stop.store(true, Ordering::Relaxed);
    let host = host_thread.join().unwrap();
    drop(host);

    // Descriptor file removed cleanly on Drop.
    assert!(discover_hosts_in(dir.path()).unwrap().is_empty());
}

#[cfg(feature = "transport")]
#[test]
fn live_launcher_spawned_mep3_handoff_env_roundtrip() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;
    use std::time::Duration;

    use melee_handoff::{HandoffControllerListener, HandoffHost};

    let listener = HandoffControllerListener::bind_loopback_tcp().unwrap();
    let env_str = listener.handoff_env().to_owned();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let host_thread = thread::spawn(move || {
        let mut host = HandoffHost::connect_env(
            &env_str,
            ClientInfo {
                name: "spawned-host".into(),
                version: "1.0.0".into(),
            },
            vec![Capability::Focus, Capability::JoinRoom],
        )
        .unwrap();
        while !stop_bg.load(Ordering::Relaxed) {
            host.poll();
            while let Some(pending) = host.next_command() {
                if let HandoffAction::JoinRoom {
                    room_id,
                    role,
                    endpoint,
                } = pending.command.action
                {
                    assert_eq!(room_id, "ROOM-42");
                    assert_eq!(role, RoomRole::Host);
                    assert_eq!(endpoint.as_deref(), Some("wss://local.invalid"));
                    host.send_ack(pending.conn_id, Ack::ok(pending.command.id, Some("joined"), None))
                        .unwrap();
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut ctrl = listener
        .accept(
            ClientInfo {
                name: "parent-launcher".into(),
                version: "2.0.0".into(),
            },
            Some(Duration::from_secs(2)),
        )
        .unwrap();
    assert_eq!(ctrl.peer_hello().client.name, "spawned-host");
    assert_eq!(ctrl.peer_hello().pid, Some(std::process::id()));
    assert!(ctrl.supports(&Capability::JoinRoom));

    let ack = ctrl
        .send_command(&Command {
            id: "join-1".into(),
            need: vec![Capability::JoinRoom],
            action: HandoffAction::JoinRoom {
                room_id: "ROOM-42".into(),
                role: RoomRole::Host,
                endpoint: Some("wss://local.invalid".into()),
            },
        })
        .unwrap();
    assert!(ack.ok);
    assert_eq!(ack.code, AckCode::Ok);

    drop(ctrl);
    stop.store(true, Ordering::Relaxed);
    host_thread.join().unwrap();
}

#[cfg(feature = "c-api")]
#[test]
fn c_api_ffi_roundtrip_and_resume_token() {
    use std::ffi::{CStr, CString};
    use std::ptr;
    use std::thread;
    use std::time::Duration;

    use melee_handoff::ffi::{
        MeleeHandoffCommand, host_ack, host_controller_count, host_create, host_destroy, host_emit_event,
        host_handoff_env, host_poll,
    };
    use melee_handoff::{HandoffController, parse_handoff_env};

    let dir = tempfile::tempdir().unwrap();
    let host_name = CString::new("ffi-host").unwrap();
    let host_ver = CString::new("0.1.0").unwrap();
    let dir_c = CString::new(dir.path().to_str().unwrap()).unwrap();
    let c_replay = CString::new("load_replay").unwrap();
    let c_takeover = CString::new("replay_takeover").unwrap();
    let caps = [c_replay.as_ptr(), c_takeover.as_ptr()];

    let host = unsafe {
        host_create(
            host_name.as_ptr(),
            host_ver.as_ptr(),
            caps.as_ptr(),
            caps.len(),
            dir_c.as_ptr(),
        )
    };
    assert!(!host.is_null());

    let env_ptr = unsafe { host_handoff_env(host) };
    assert!(!env_ptr.is_null());
    let env_str = unsafe { CStr::from_ptr(env_ptr) }.to_str().unwrap().to_owned();
    let target = parse_handoff_env(&env_str).unwrap();

    let ctrl_thread = thread::spawn(move || {
        let mut ctrl = HandoffController::connect(
            &target,
            ClientInfo {
                name: "ffi-ctrl".into(),
                version: "1.0.0".into(),
            },
        )
        .unwrap();
        let ack = ctrl
            .send_command(&Command {
                id: "ffi-cmd-1".into(),
                need: vec![Capability::LoadReplay, Capability::ReplayTakeover],
                action: HandoffAction::LoadReplay {
                    path: "/replays/ffi.slp".into(),
                    start_frame: Some(300),
                    takeover_frame: Some(360),
                    takeover_port: Some(1),
                },
            })
            .unwrap();
        assert!(ack.ok);
        assert_eq!(ack.code, AckCode::Ok);
        assert_eq!(ack.resume_token.as_ref().map(ResumeToken::as_str), Some("rt_ffi_1"));

        // Receive private event emitted via melee_handoff_host_emit_event.
        let ev_msg = ctrl.next_message().unwrap().unwrap();
        assert_eq!(
            ev_msg,
            HandoffMessage::Event(
                HandoffEvent::new("room_invite", serde_json::json!({"room_code": "FFI-99"})).unwrap()
            )
        );
    });

    let mut cmd = MeleeHandoffCommand {
        conn_id: 0,
        id: ptr::null(),
        kind: 0,
        path: ptr::null(),
        has_start_frame: 0,
        start_frame: 0,
        has_takeover_frame: 0,
        takeover_frame: 0,
        takeover_port: 0,
        room_id: ptr::null(),
        room_role: 0,
        endpoint: ptr::null(),
        resume_token: ptr::null(),
        online_state: ptr::null(),
        online_queue: ptr::null(),
        action_json: ptr::null(),
    };

    let mut received = false;
    for _ in 0..200 {
        let rc = unsafe { host_poll(host, &mut cmd) };
        if rc == 1 {
            received = true;
            assert_eq!(unsafe { host_controller_count(host) }, 1);
            assert_eq!(cmd.kind, 3); // MELEE_HANDOFF_ACTION_LOAD_REPLAY
            assert_eq!(unsafe { CStr::from_ptr(cmd.id) }.to_str().unwrap(), "ffi-cmd-1");
            assert_eq!(
                unsafe { CStr::from_ptr(cmd.path) }.to_str().unwrap(),
                "/replays/ffi.slp"
            );
            assert_eq!(cmd.has_start_frame, 1);
            assert_eq!(cmd.start_frame, 300);
            assert_eq!(cmd.has_takeover_frame, 1);
            assert_eq!(cmd.takeover_frame, 360);
            assert_eq!(cmd.takeover_port, 1);
            let action_json = unsafe { CStr::from_ptr(cmd.action_json) }.to_str().unwrap();
            assert!(action_json.contains("\"load_replay\""));

            let ok_msg = CString::new("ffi loaded").unwrap();
            let rt = CString::new("rt_ffi_1").unwrap();
            let ack_rc = unsafe { host_ack(host, cmd.conn_id, cmd.id, 0, ok_msg.as_ptr(), rt.as_ptr()) };
            assert_eq!(ack_rc, 0);

            let ev_kind = CString::new("room_invite").unwrap();
            let ev_data = CString::new(r#"{"room_code":"FFI-99"}"#).unwrap();
            let ev_rc = unsafe { host_emit_event(host, ev_kind.as_ptr(), ev_data.as_ptr()) };
            assert_eq!(ev_rc, 1);
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(received);

    ctrl_thread.join().unwrap();
    unsafe { host_destroy(host) };
}

#[cfg(all(feature = "transport", unix))]
#[test]
fn unix_socket_and_descriptor_enforce_0600_permissions() {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;
    use std::time::Duration;

    use melee_handoff::{HandoffController, HandoffHost, discover_hosts_in};

    let base = tempfile::tempdir().unwrap();
    let reg_dir = base.path().join("handoff-reg");
    let mut host = HandoffHost::bind_in(
        &reg_dir,
        ClientInfo {
            name: "unix-host".into(),
            version: "0.1.0".into(),
        },
        vec![Capability::Focus],
    )
    .unwrap();

    // Directory is 0700; socket and descriptor are 0600.
    let dir_mode = fs::metadata(&reg_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);

    let found = discover_hosts_in(&reg_dir).unwrap();
    assert_eq!(found.len(), 1);
    let desc = found[0].clone();
    let sock_path = desc.transport.unix.as_deref().unwrap();
    let sock_mode = fs::metadata(sock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(sock_mode, 0o600);
    let desc_path = reg_dir.join(format!("{}.json", desc.pid));
    let desc_mode = fs::metadata(&desc_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(desc_mode, 0o600);

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let host_thread = thread::spawn(move || {
        while !stop_bg.load(Ordering::Relaxed) {
            host.poll();
            while let Some(pending) = host.next_command() {
                host.send_ack(pending.conn_id, Ack::ok(pending.command.id, Some("focused"), None))
                    .unwrap();
            }
            thread::sleep(Duration::from_millis(5));
        }
        host
    });

    let mut ctrl = HandoffController::connect_descriptor(
        &desc,
        ClientInfo {
            name: "unix-ctrl".into(),
            version: "0.1.0".into(),
        },
    )
    .unwrap();
    let ack = ctrl
        .send_command(&Command {
            id: "u-1".into(),
            need: vec![Capability::Focus],
            action: HandoffAction::Focus,
        })
        .unwrap();
    assert!(ack.ok);
    assert_eq!(ack.code, AckCode::Ok);

    drop(ctrl);
    stop.store(true, Ordering::Relaxed);
    let host = host_thread.join().unwrap();
    drop(host);

    assert!(!std::path::Path::new(sock_path).exists());
    assert!(!desc_path.exists());
}

#[cfg(feature = "transport")]
#[test]
fn emit_event_split_reader_writer_interleaved_and_nonblocking_listener() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::thread;
    use std::time::Duration;

    use melee_handoff::{
        HandoffController, HandoffControllerListener, HandoffControllerReader, HandoffControllerWriter, HandoffHost,
        parse_handoff_env,
    };

    fn assert_send<T: Send>() {}
    assert_send::<HandoffControllerReader>();
    assert_send::<HandoffControllerWriter>();

    // 1. Non-blocking HandoffControllerListener returns WouldBlock when idle and exposes local_addr().
    let listener = HandoffControllerListener::bind_loopback_tcp().unwrap();
    let bound_addr = listener.local_addr().unwrap();
    assert!(bound_addr.ip().is_loopback());
    assert_ne!(bound_addr.port(), 0);
    listener.set_nonblocking(true).unwrap();

    let launcher_info = ClientInfo {
        name: "test-launcher".into(),
        version: "0.2.0".into(),
    };
    let would_block = listener.accept(launcher_info.clone(), Some(Duration::from_secs(2)));
    assert!(matches!(
        would_block,
        Err(Error::Io { ref source, .. }) if source.kind() == std::io::ErrorKind::WouldBlock
    ));

    // Spawn an outbound host connecting to MEP3_HANDOFF; poll accept non-blocking until connected.
    let env_str = listener.handoff_env().to_owned();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_host = Arc::clone(&stop);

    let host_thread = thread::spawn(move || {
        let mut host = HandoffHost::connect_env(
            &env_str,
            ClientInfo {
                name: "split-host".into(),
                version: "0.2.0".into(),
            },
            vec![Capability::Focus, Capability::Other("x.example.ranked".into())],
        )
        .unwrap();

        let mut sent_interleaved = false;
        while !stop_host.load(Ordering::Relaxed) {
            host.poll();
            while let Some(pending) = host.next_command() {
                if !sent_interleaved && pending.command.id == "cmd-interleaved" {
                    sent_interleaved = true;
                    // Emit two private events BEFORE replying with Ack to test interleaving.
                    let n1 = host.emit_event(
                        &HandoffEvent::new("device_auth", serde_json::json!({"code": "ABCD-1234"})).unwrap(),
                    );
                    let n2 = host
                        .emit_event(&HandoffEvent::new("room_invite", serde_json::json!({"room": "PRIV-99"})).unwrap());
                    assert_eq!(n1, 1);
                    assert_eq!(n2, 1);
                    host.send_ack(pending.conn_id, Ack::ok(pending.command.id, Some("focused"), None))
                        .unwrap();
                } else if pending.command.id == "cmd-split-1" {
                    host.send_ack(pending.conn_id, Ack::ok(pending.command.id, Some("split-ok"), None))
                        .unwrap();
                    let n = host.emit_event(
                        &HandoffEvent::new("restarting", serde_json::json!({"resume_token": "rt_next"})).unwrap(),
                    );
                    assert_eq!(n, 1);
                } else if let HandoffAction::Unknown { ref kind, .. } = pending.command.action {
                    assert_eq!(kind, "x.example.ranked.queue");
                    host.send_ack(pending.conn_id, Ack::ok(pending.command.id, Some("ranked-ok"), None))
                        .unwrap();
                }
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    let mut ctrl = loop {
        match listener.accept(launcher_info.clone(), Some(Duration::from_secs(2))) {
            Ok(c) => break c,
            Err(Error::Io { ref source, .. }) if source.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("unexpected accept error: {e}"),
        }
    };
    assert_eq!(ctrl.peer_hello().pid, Some(std::process::id()));
    assert_eq!(ctrl.peer_hello().client.name, "split-host");

    // 2. Interleaved events arriving during send_command() are buffered in order in drain_events().
    let ack = ctrl
        .send_command(&Command {
            id: "cmd-interleaved".into(),
            need: vec![Capability::Focus],
            action: HandoffAction::Focus,
        })
        .unwrap();
    assert!(ack.ok);
    assert_eq!(ack.id, "cmd-interleaved");
    let drained = ctrl.drain_events();
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].event, "device_auth");
    assert_eq!(drained[0].data["code"], "ABCD-1234");
    assert_eq!(drained[1].event, "room_invite");
    assert_eq!(drained[1].data["room"], "PRIV-99");
    assert!(ctrl.drain_events().is_empty());

    // 3. Custom x.<vendor>.* action works when its capability is in `need`, fails closed when omitted.
    let bad_custom = ctrl
        .send_command(&Command {
            id: "cmd-custom-no-need".into(),
            need: vec![Capability::Focus],
            action: HandoffAction::Unknown {
                kind: "x.example.ranked.queue".into(),
                raw: serde_json::json!({"kind": "x.example.ranked.queue"}),
            },
        })
        .unwrap();
    assert!(!bad_custom.ok);
    assert_eq!(bad_custom.code, AckCode::UnsupportedNeed);

    let ok_custom = ctrl
        .send_command(&Command {
            id: "cmd-custom-ok".into(),
            need: vec![Capability::Other("x.example.ranked".into())],
            action: HandoffAction::Unknown {
                kind: "x.example.ranked.queue".into(),
                raw: serde_json::json!({"kind": "x.example.ranked.queue", "tier": "gold"}),
            },
        })
        .unwrap();
    assert!(ok_custom.ok);
    assert_eq!(ok_custom.message.as_deref(), Some("ranked-ok"));

    // 4. Split controller into Send reader and writer threads for concurrent Ack + Event handling.
    let (mut reader, mut writer) = ctrl.split();
    assert_eq!(reader.peer_hello().pid, Some(std::process::id()));
    assert_eq!(writer.peer_hello().pid, Some(std::process::id()));
    assert!(writer.supports(&Capability::Focus));

    let reader_thread = thread::spawn(move || {
        let mut received = Vec::new();
        for _ in 0..2 {
            let msg = reader.next_message().unwrap().unwrap();
            received.push(msg);
        }
        received
    });

    writer
        .send_command_async(&Command {
            id: "cmd-split-1".into(),
            need: vec![Capability::Focus],
            action: HandoffAction::Focus,
        })
        .unwrap();

    let msgs = reader_thread.join().unwrap();
    assert_eq!(msgs.len(), 2);
    assert!(matches!(&msgs[0], HandoffMessage::Ack(a) if a.ok && a.id == "cmd-split-1"));
    assert!(matches!(
        &msgs[1],
        HandoffMessage::Event(ev)
            if ev.event == "restarting" && ev.data["resume_token"] == "rt_next"
    ));

    drop(writer);
    stop.store(true, Ordering::Relaxed);
    host_thread.join().unwrap();

    // 5. Host listening mode also propagates Hello.pid and tolerates disconnected peers on emit_event.
    let mut host = HandoffHost::bind_loopback_tcp(
        ClientInfo {
            name: "listening-host".into(),
            version: "0.2.0".into(),
        },
        vec![Capability::Focus],
        None,
    )
    .unwrap();
    let target = parse_handoff_env(host.handoff_env().unwrap()).unwrap();
    let stop2 = Arc::new(AtomicBool::new(false));
    let stop2_bg = Arc::clone(&stop2);
    let host2_thread = thread::spawn(move || {
        while !stop2_bg.load(Ordering::Relaxed) {
            host.poll();
            thread::sleep(Duration::from_millis(5));
        }
        host
    });

    let c1 = HandoffController::connect(&target, launcher_info.clone()).unwrap();
    assert_eq!(c1.peer_hello().pid, Some(std::process::id()));
    drop(c1);

    stop2.store(true, Ordering::Relaxed);
    let mut host = host2_thread.join().unwrap();
    // Emitting an event after controller dropped must not panic or hang; returns 0 or cleans up cleanly.
    let _ = host.emit_event(&HandoffEvent::new("restarting", serde_json::json!({})).unwrap());
    host.poll();
    assert_eq!(host.controller_count(), 0);
}
