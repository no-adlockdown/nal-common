use common_proto::{m2::*, *};
use prost::Message;
#[test]
fn legacy_fields_and_m2_tags() {
    let legacy = b"\x0a\x01r\x12\x01s\x1a\x01h\x22\x01t\x2a\x01m";
    let mut r = ApprovalRequest::decode(legacy.as_slice()).unwrap();
    assert_eq!(r.encode_to_vec(), legacy);
    r.args = vec!["a".into()];
    r.argv_digest = vec![0xff];
    r.requested_duration_seconds = 5;
    r.revision = 7;
    let mut expected = legacy.to_vec();
    expected.extend_from_slice(b"\x5a\x01a\x62\x01\xff\x68\x05\x70\x07");
    assert_eq!(r.encode_to_vec(), expected);
    let rule = RuleV2 {
        execution: Some(rule_v2::Execution::Elevation(ElevationSpec {
            flow: 2,
            require_staging: true,
            ..Default::default()
        })),
        ..Default::default()
    };
    assert_eq!(rule.encode_to_vec(), b"\x6a\x04\x10\x02\x20\x01");
    let g = Grant {
        target_path: "p".into(),
        target_volume_file_id: Some(ObjectId {
            volume: 1,
            file_id: vec![],
        }),
        ..Default::default()
    };
    assert_eq!(g.encode_to_vec(), b"\x82\x01\x01p\x8a\x01\x02\x08\x01");
}

#[test]
fn revocations_and_outbox_cross_each_wire_boundary() {
    use internal::v2::{internal_frame::Op, *};
    fn roundtrip<T: Message + Default + PartialEq + std::fmt::Debug>(v: T) {
        assert_eq!(T::decode(v.encode_to_vec().as_slice()).unwrap(), v);
    }
    let signed = SignedRevocationSet {
        raw_payload: vec![8, 2, 0x78, 1],
        signature: vec![42; 64],
    };
    let event = GrantReceiptEvent {
        seq: 17,
        grant_id: "grant".into(),
        request_id: "request".into(),
        grant_envelope_sha256: vec![3; 32],
        phase: "GrantConsumed".into(),
        occurred_at_unix: 123,
        pid: Some(11),
        error: String::new(),
    };
    for op in [
        Op::Hello(Hello {
            revocations: Some(signed.clone()),
            ..Default::default()
        }),
        Op::DrainGrantReceipts(DrainGrantReceiptsRequest {
            limit: 10,
            ack_through_seq: 16,
        }),
        Op::GrantReceipts(DrainGrantReceiptsResponse {
            events: vec![event.clone()],
        }),
    ] {
        roundtrip(InternalFrame {
            correlation_id: vec![1],
            op: Some(op),
        });
    }
    roundtrip(GetBundleV2Response {
        revocations: Some(signed.clone()),
        result: Some(get_bundle_v2_response::Result::NotModified(true)),
    });
    roundtrip(HeartbeatRequest {
        grant_receipts: vec![event],
        ..Default::default()
    });
    roundtrip(HeartbeatResponse {
        acked_grant_receipt_seq: 17,
        revocations: Some(signed),
        ..Default::default()
    });
    let legacy = HeartbeatResponse::decode(&b"\x10\x01"[..]).unwrap();
    assert_eq!(
        (legacy.revocations, legacy.acked_grant_receipt_seq),
        (None, 0)
    );
}
