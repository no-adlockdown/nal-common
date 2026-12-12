use common_policy::{m2::*, *};
use rule_v2::{Execution, Selector};
const ID: &str = "12345678-1234-4321-8123-123456789abc";
fn rule() -> RuleV2 {
    RuleV2 {
        id: ID.into(),
        action: 2,
        scope: Some(Scope {
            value: Some(scope::Value::Everyone(Empty {})),
        }),
        selector: Some(Selector::DeviceDenyAttrs(Attributes {
            product: Some("Finance".into()),
            ..Default::default()
        })),
        ..Default::default()
    }
}
#[test]
fn argv_vectors_and_templates() {
    for (args, gold) in [
        (
            vec![],
            include_bytes!("../../../testvectors/m2/argv-empty.sha256"),
        ),
        (
            vec!["".into()],
            include_bytes!("../../../testvectors/m2/argv-empty-string.sha256"),
        ),
        (
            vec!["한글".into(), "😃".into(), "\"".into(), "\\".into()],
            include_bytes!("../../../testvectors/m2/argv-unicode.sha256"),
        ),
    ] {
        assert_eq!(&compute_argv_digest(&args), gold)
    }
    let p = r"C:\NAL staging\a.msi";
    let (image, args) = execution_arguments(FileKind::Msi, p, &[]).unwrap();
    assert_eq!(
        build_command_line(&image, &args).unwrap(),
        r#""C:\Windows\System32\msiexec.exe" "/i" "C:\NAL staging\a.msi""#
    );
    assert!(execution_arguments(FileKind::Msi, p, &["".into()]).is_err());
    let exe = r"C:\stage\p.exe";
    assert_eq!(build_command_line(exe, &[]).unwrap(), r#""C:\stage\p.exe""#);
    assert_eq!(
        build_command_line(exe, &["".into()]).unwrap(),
        r#""C:\stage\p.exe" """#
    );
    let mut req = ApprovalRequest {
        args: vec!["".into()],
        argv_digest: compute_argv_digest(&[]).to_vec(),
        ..Default::default()
    };
    assert!(validate_request_args(&req).is_err());
    req.args.clear();
    assert!(validate_request_args(&req).is_ok());
}
#[test]
fn t04_unsigned_only_device_deny() {
    let mut r = rule();
    assert!(validate_rule_v2(&r).is_ok());
    for action in [1, 3, 4, 5] {
        r.action = action;
        assert!(validate_rule_v2(&r).is_err());
    }
    r.action = 2;
    r.scope = Some(Scope {
        value: Some(scope::Value::Principals(Sids {
            sids: vec!["S-1-5-18".into()],
        })),
    });
    assert_eq!(validate_rule_v2(&r), Err("V-1"));
    for a in [
        Attributes {
            product: Some("a".into()),
            description: Some("b".into()),
            ..Default::default()
        },
        Attributes {
            product: Some("*".into()),
            ..Default::default()
        },
        Attributes {
            company: Some("a".into()),
            ..Default::default()
        },
    ] {
        assert!(validate_attributes(&a, true).is_err())
    }
}
#[test]
fn elevation_execution_matrix() {
    let mut r = rule();
    r.selector = Some(Selector::Hash(Hash {
        authenticode_sha256: vec![0; 32],
        file_sha256: Some(vec![1; 32]),
        ..Default::default()
    }));
    for action in [1, 2, 3, 4, 5] {
        for flow in [0, 1, 2, 3, 4, 5] {
            for staging in [true, false] {
                for ttl in [Some(0), Some(1), None] {
                    r.action = action;
                    r.execution = Some(Execution::Elevation(ElevationSpec {
                        flow,
                        require_staging: staging,
                        template_id: "elev.app".into(),
                        max_duration_seconds: ttl,
                    }));
                    assert_eq!(
                        validate_rule_v2(&r).is_ok(),
                        action == 3 && (1..=4).contains(&flow) && staging && ttl != Some(0)
                    );
                }
            }
        }
    }
    r.action = 3;
    r.execution = None;
    assert!(validate_rule_v2(&r).is_err());
}
#[test]
fn acl_exec_one() {
    let mut b = BundleV2 {
        host_ids: vec!["host".into()],
        roots: vec![ManagedRoot {
            root_id: ID.into(),
            host: "host".into(),
            volume: 1,
            file_id: vec![1; 16],
            ..Default::default()
        }],
        ..Default::default()
    };
    for path in [
        r"C:\",
        r"C:\Windows\Temp",
        r"C:\PROGram Files\nal",
        r"C:\ProgramData",
        r"C:\programdata\NAL",
        r"C:\Work\..\windows",
        r"C:\PROGRA~1",
    ] {
        b.roots[0].path = path.into();
        assert!(validate_policy_v2(&b).is_err());
    }
    b.roots[0].path = r"C:\Work".into();
    b.acl.push(AclRule {
        rule_id: "12345678-1234-4321-8123-123456789ab1".into(),
        revision: 1,
        host: "host".into(),
        trustee_sid: "S-1-5-18".into(),
        root_id: ID.into(),
        kind: "directory".into(),
        scope: "tree".into(),
        coverage: "managed_only".into(),
        mask: 0x1301bf,
        exp: 10,
        target_volume_file_id: Some(ObjectId {
            volume: 1,
            file_id: vec![1; 16],
        }),
        ..Default::default()
    });
    b.rules.push(RuleV2 {
        action: 1,
        selector: Some(Selector::ManagedPath(r"C:\work\App.exe".into())),
        ..rule()
    });
    assert_eq!(validate_policy_v2(&b), Err("ACL-EXEC-1"));
    b.rules[0].selector = Some(Selector::ManagedPath(r"C:\Workspace\App.exe".into()));
    assert!(validate_policy_v2(&b).is_ok());
}

#[test]
fn tree_modify_contributions() {
    let r = AclRule {
        scope: "tree".into(),
        kind: "directory".into(),
        mask: 0x001301bf,
        ..Default::default()
    };
    let pairs = |target, dir| {
        acl_contributions(&r, target, dir)
            .unwrap()
            .into_iter()
            .map(|c| (c.flags, c.mask))
            .collect::<Vec<_>>()
    };
    assert_eq!(pairs(true, true), [(0, 0x001201bf), (0x0b, 0x001301bf)]);
    assert_eq!(pairs(false, true), [(3, 0x001301bf)]);
    assert_eq!(pairs(false, false), [(0, 0x001301bf)]);
}

#[test]
fn receipt_phases_and_grant_event_bounds() {
    use common_policy::{
        validate_grant_receipt, validate_receipt_phase, GRANT_CONSUMED, GRANT_FAILED,
        GRANT_INSTALLED,
    };
    for phase in [
        "Prepared",
        "Applying",
        "Applied",
        "Partial",
        "Failed",
        "acl-status",
        "recovery",
        GRANT_INSTALLED,
        GRANT_CONSUMED,
        GRANT_FAILED,
    ] {
        assert!(validate_receipt_phase(phase));
    }
    for phase in ["Grant", "grantinstalled", "Applied ", "", "unknown"] {
        assert!(!validate_receipt_phase(phase));
    }
    let mut event = common_proto::m2::GrantReceiptEvent {
        seq: 1,
        grant_id: "12345678-1234-4321-8123-123456789abc".into(),
        request_id: "12345678-1234-4321-8123-123456789abd".into(),
        grant_envelope_sha256: vec![3; 32],
        phase: GRANT_INSTALLED.into(),
        occurred_at_unix: 1,
        ..Default::default()
    };
    assert!(validate_grant_receipt(&event));
    event.phase = GRANT_CONSUMED.into();
    assert!(validate_grant_receipt(&event));
    event.phase = "Applied".into();
    assert!(!validate_grant_receipt(&event));
    event.phase = GRANT_FAILED.into();
    assert!(!validate_grant_receipt(&event));
    event.error = "e".repeat(1024);
    assert!(validate_grant_receipt(&event));
    event.error.push('!');
    assert!(!validate_grant_receipt(&event));
    event.error = "failed".into();
    event.grant_envelope_sha256.pop();
    assert!(!validate_grant_receipt(&event));
}
