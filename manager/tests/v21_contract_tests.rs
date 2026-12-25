//! V2.1 Contract Tests for Desktop Manager Rust core (M2, L6, M5, kpi_v21).
//! Directly validates against fixtures under `contracts/pda-v21/`.
use serde_json::{json, Value};
use std::cell::RefCell;
use supra_pda_manager_core::offline_otp::{decode_hex_32, v21_device_totp, v21_recovery_4to6};
use supra_pda_manager_core::v2_contract::{
    is_protected_package, validate_package_deny, Api, ApiError, AssetState, AssetUpdateRequest,
    AssetUpdateResponse, CanonicalAsset, Exterior, KpiV21, PolicyBatchItemStatus,
    PolicyBatchPhase, PolicyBatchSession, PolicyBatchTarget, PolicyRuleInput, RecallState,
    V2Client, PROTECTED_PACKAGES, REVISION_CONFLICT_PROMPT,
};

struct FakeApi {
    calls: RefCell<Vec<(String, Value)>>,
    replies: RefCell<Vec<Result<Value, ApiError>>>,
}
impl FakeApi {
    fn new(replies: Vec<Result<Value, ApiError>>) -> Self {
        Self {
            calls: RefCell::new(Vec::new()),
            replies: RefCell::new(replies),
        }
    }
}
impl Api for FakeApi {
    fn call(&self, op: &str, body: Value) -> Result<Value, ApiError> {
        self.calls.borrow_mut().push((op.to_owned(), body));
        self.replies.borrow_mut().remove(0)
    }
}

fn fixture(name: &str) -> Value {
    let path = format!("{}/../contracts/pda-v21/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"))
}

fn key_hex(ch: char) -> String {
    ch.to_string().repeat(64)
}

#[test]
fn m2_asset_update_matches_contract_fixtures_and_handles_cas_conflict() {
    let req_val = fixture("asset_update.request.json");
    let ok_val = fixture("asset_update.success.json");
    let conflict_val = fixture("asset_update.cas_conflict.json");

    let req: AssetUpdateRequest = serde_json::from_value(req_val).expect("parse asset_update.request.json");
    assert_eq!(req.request_id, "req-au-0001");
    assert_eq!(req.expected_asset_revision, 2);
    assert_eq!(req.asset_state, Some(AssetState::Available));
    assert_eq!(req.exterior, Some(Exterior::Good));

    let api = FakeApi::new(vec![Ok(ok_val.clone()), Ok(conflict_val)]);
    let client = V2Client::new(&api);

    let res: AssetUpdateResponse = client.asset_update(&req).expect("asset_update success");
    assert!(res.ok);
    assert_eq!(res.request_id, "req-au-0001");
    assert_eq!(res.asset_state, AssetState::Available);
    assert_eq!(res.exterior, Exterior::Good);
    assert_eq!(res.recall_state, RecallState::Idle);
    assert_eq!(res.asset_revision, 3);
    assert!(!res.loan_session_revoked);

    // CAS_CONFLICT fixture returns clear reload prompt
    let err = client.asset_update(&req).expect_err("expected CAS conflict");
    assert_eq!(err, ApiError::RevisionConflict(REVISION_CONFLICT_PROMPT.to_owned()));

    // Replay fixture deserializes with idempotent_replay=true; legacy success defaults to false
    assert!(!res.idempotent_replay);
    let replay_val = fixture("asset_update.replay.json");
    let replay_api = FakeApi::new(vec![Ok(replay_val)]);
    let replay_res = V2Client::new(&replay_api).asset_update(&req).expect("asset_update replay");
    assert!(replay_res.idempotent_replay);
    assert_eq!(replay_res.asset_revision, 3);
}

#[test]
fn m2_dashboard_snapshot_fixture_legacy_fallback_and_kpi_v21() {
    let snapshot = fixture("dashboard_snapshot.success.json");
    // Legacy snapshot fixture has kpi_v2 but no kpi_v21 -> must return None safely without error
    assert_eq!(KpiV21::from_stats(Some(&snapshot)), None);

    // V2.1 snapshot with kpi_v21 parses cleanly and respects total formula
    let mut v21_snapshot = snapshot;
    v21_snapshot["kpi_v21"] = json!({
        "as_of": 1733300003000i64,
        "total": 12,
        "available": 5,
        "in_use": 4,
        "damaged_at_dc": 2,
        "sent_for_repair": 1,
        "idle": 4,
        "launcher_locked": 2,
        "ota_outdated": 1,
        "formula": "total = available + in_use + damaged_at_dc + sent_for_repair",
        "revision": 7
    });
    let kpi = KpiV21::from_stats(Some(&v21_snapshot)).expect("parse kpi_v21");
    assert_eq!(kpi.total, 12);
    assert_eq!(kpi.available + kpi.in_use + kpi.damaged_at_dc + kpi.sent_for_repair, kpi.total);
    assert_eq!(kpi.ota_outdated, 1);
    assert_eq!(kpi.revision, Some(7));

    // Legacy device row without V2.1 fields falls back to safe defaults
    let legacy = CanonicalAsset::from_row(&json!({"device_key": key_hex('1'), "serial": "SN-OLD"}));
    assert_eq!(legacy.asset_revision, 0);
    assert_eq!(legacy.device_policy_revision, 0);
    assert_eq!(legacy.recall_state, RecallState::Idle);
    assert!(legacy.package_deny.is_empty());
}

#[test]
fn m5_client_guard_blocks_all_protected_packages_before_network() {
    assert_eq!(PROTECTED_PACKAGES.len(), 11);
    for pkg in PROTECTED_PACKAGES {
        assert!(is_protected_package(pkg), "must be protected: {pkg}");
        assert_eq!(
            validate_package_deny(&[(*pkg).to_owned()]),
            Err(ApiError::ProtectedPackageForbidden((*pkg).to_owned()))
        );
        // Also blocked inside PolicyBatchSession::new (package_deny and rules allowed=false)
        let target_deny = PolicyBatchTarget {
            device_key: key_hex('a'),
            expected_device_policy_revision: Some(0),
            rules: vec![],
            package_deny: vec![(*pkg).to_owned()],
            package_deny_remove: vec![],
        };
        assert_eq!(
            PolicyBatchSession::new(vec![target_deny], "test").unwrap_err(),
            ApiError::ProtectedPackageForbidden((*pkg).to_owned())
        );
        let target_rule_deny = PolicyBatchTarget {
            device_key: key_hex('a'),
            expected_device_policy_revision: Some(0),
            rules: vec![PolicyRuleInput {
                package_name: (*pkg).to_owned(),
                cert_hash: key_hex('b'),
                allowed: false,
            }],
            package_deny: vec![],
            package_deny_remove: vec![],
        };
        assert_eq!(
            PolicyBatchSession::new(vec![target_rule_deny], "test").unwrap_err(),
            ApiError::ProtectedPackageForbidden((*pkg).to_owned())
        );
    }
    // Non-protected package is allowed in package_deny
    assert!(validate_package_deny(&["com.example.unwanted".into()]).is_ok());
}

#[test]
fn m5_policy_batch_two_phase_idempotent_retry_partial_success_and_fixtures() {
    // Also verify contract fixture files parse cleanly
    let _req_fixture = fixture("policy_batch.request.json");
    let _apply_fixture = fixture("policy_batch.apply_success.json");
    let unsupported_err_fixture = fixture("policy_batch.preview_unsupported.json");
    let protected_err_fixture = fixture("policy_batch.protected_package_deny_forbidden.json");
    assert_eq!(unsupported_err_fixture["error_code"], "UNSUPPORTED");
    assert_eq!(protected_err_fixture["http_status"], 400);

    let d1 = key_hex('1');
    let d2 = key_hex('2');
    let d3 = key_hex('3');
    let targets = vec![
        PolicyBatchTarget {
            device_key: d1.clone(),
            expected_device_policy_revision: Some(1),
            rules: vec![],
            package_deny: vec!["com.blocked.game".into()],
            package_deny_remove: vec![],
        },
        PolicyBatchTarget {
            device_key: d2.clone(),
            expected_device_policy_revision: Some(1),
            rules: vec![],
            package_deny: vec!["com.blocked.game".into()],
            package_deny_remove: vec![],
        },
        PolicyBatchTarget {
            device_key: d3.clone(),
            expected_device_policy_revision: Some(1),
            rules: vec![],
            package_deny: vec!["com.blocked.game".into()],
            package_deny_remove: vec![],
        },
    ];

    let mut session = PolicyBatchSession::new(targets, "chặn app ngoài luồng")
        .unwrap()
        .with_request_id("req-pb-0001")
        .unwrap();

    // APPLY before PREVIEW is blocked locally
    let empty_api = FakeApi::new(vec![]);
    assert_eq!(
        session.run_apply(&V2Client::new(&empty_api)),
        Err(ApiError::Invalid("preview_required_before_apply"))
    );
    assert!(empty_api.calls.borrow().is_empty());

    // 1) PREVIEW returns READY (d1), UNSUPPORTED < 0.4.14 (d2), CONFLICT (d3)
    let preview_reply = json!({
        "phase": "PREVIEW",
        "request_id": "req-pb-0001",
        "policy_rev": 5,
        "global_policy_revision": 1,
        "summary": {"total": 3, "applied": 0, "ready": 1, "unsupported": 1, "conflict": 1, "failed": 0},
        "results": [
            {"device_key": d1, "status": "READY", "applied": false, "will_change": true, "current_device_policy_revision": 1, "next_device_policy_revision": 2, "package_deny": ["com.blocked.game"]},
            {"device_key": d2, "status": "UNSUPPORTED", "error_code": "UNSUPPORTED", "launcher_version": "0.4.13", "applied": false},
            {"device_key": d3, "status": "CONFLICT", "error_code": "POLICY_REVISION_CONFLICT", "current_device_policy_revision": 2, "expected_device_policy_revision": 1, "applied": false}
        ]
    });

    // 2) First APPLY hits transient Transport error -> retry MUST reuse exact same request_id
    let apply_reply = json!({
        "phase": "APPLY",
        "request_id": "req-pb-0001",
        "policy_rev": 6,
        "global_policy_revision": 1,
        "idempotent_replay": false,
        "summary": {"total": 3, "applied": 1, "ready": 0, "unsupported": 1, "conflict": 1, "failed": 0},
        "results": [
            {"device_key": d1, "status": "APPLIED", "applied": true, "changed": true, "device_policy_revision": 2, "policy_rev": 6, "package_deny": ["com.blocked.game"]},
            {"device_key": d2, "status": "UNSUPPORTED", "error_code": "UNSUPPORTED", "launcher_version": "0.4.13", "applied": false},
            {"device_key": d3, "status": "CONFLICT", "error_code": "POLICY_REVISION_CONFLICT", "current_device_policy_revision": 2, "expected_device_policy_revision": 1, "applied": false}
        ]
    });

    let api = FakeApi::new(vec![
        Ok(preview_reply),
        Err(ApiError::Transport),
        Ok(apply_reply),
    ]);
    let client = V2Client::new(&api);

    let prev = session.run_preview(&client).expect("preview ok");
    assert_eq!(prev.phase, PolicyBatchPhase::Preview);
    assert_eq!(prev.summary.ready, 1);
    assert_eq!(prev.unsupported_devices().len(), 1);
    assert_eq!(prev.unsupported_devices()[0].launcher_version.as_deref(), Some("0.4.13"));
    assert_eq!(prev.conflicted_devices().len(), 1);

    // First APPLY fails with Transport
    assert_eq!(session.run_apply(&client), Err(ApiError::Transport));
    // Retry APPLY succeeds with identical request_id
    let applied = session.run_apply(&client).expect("retry apply ok");
    assert_eq!(applied.phase, PolicyBatchPhase::Apply);
    assert!(applied.is_partial_success());
    assert_eq!(applied.applied_devices().len(), 1);
    assert_eq!(applied.applied_devices()[0].status, PolicyBatchItemStatus::Applied);
    assert_eq!(applied.applied_devices()[0].device_policy_revision, Some(2));
    assert_eq!(applied.unsupported_devices().len(), 1);
    assert_eq!(applied.conflicted_devices().len(), 1);

    let calls = api.calls.borrow();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].0, "policy/batch");
    assert_eq!(calls[0].1["phase"], "PREVIEW");
    assert_eq!(calls[1].1["phase"], "APPLY");
    assert_eq!(calls[2].1["phase"], "APPLY");
    assert_eq!(calls[1].1["request_id"], "req-pb-0001");
    assert_eq!(calls[2].1["request_id"], "req-pb-0001");
}

#[test]
fn l6_otp_leading_zero_vectors_spot_check() {
    let k_totp = decode_hex_32("a8e83326c4b7bea32c168d7837a7dd721f49157348e73f30f3d796db983e2bd4").unwrap();
    let code = v21_device_totp(&k_totp, "0000000000000000000000000000000000000000000000000000000000000001", 3, 0).unwrap();
    assert_eq!(code, "088338");
    let k_rec = decode_hex_32("488dbee59a593d2a3074e3a7b00b223dca221aa1052fa2bec5c801230e0a8800").unwrap();
    let rec = v21_recovery_4to6(&k_rec, "000000000000000000000000000000000000000000000000000000000000000b", "SN-V21-001", 1, "0001").unwrap();
    assert_eq!(rec, "088380");
}

#[test]
fn m5_policy_batch_d94766825_preview_id_errors_and_scope_changed() {
    let d1 = key_hex('1');
    let d2 = key_hex('2');
    let targets = vec![
        PolicyBatchTarget {
            device_key: d1.clone(),
            expected_device_policy_revision: Some(1),
            rules: vec![],
            package_deny: vec!["com.blocked.app".into()],
            package_deny_remove: vec![],
        },
        PolicyBatchTarget {
            device_key: d2.clone(),
            expected_device_policy_revision: Some(1),
            rules: vec![],
            package_deny: vec!["com.blocked.app".into()],
            package_deny_remove: vec![],
        },
    ];
    let preview_uuid = "11111111-2222-3333-4444-555555555555";
    let api = FakeApi::new(vec![
        Ok(json!({
            "phase": "PREVIEW",
            "preview_id": preview_uuid,
            "policy_rev": 10,
            "global_policy_revision": 2,
            "summary": {"selected": 2, "total": 2, "ready": 2, "unsupported": 0, "scope_changed": 0, "conflict": 0, "failed": 0},
            "results": [
                {"device_key": d1, "status": "READY", "applied": false, "will_change": true},
                {"device_key": d2, "status": "READY", "applied": false, "will_change": true}
            ]
        })),
        Ok(json!({"error": "PREVIEW_EXPIRED", "error_code": "PREVIEW_EXPIRED"})),
        Ok(json!({"error": "PREVIEW_PAYLOAD_MISMATCH", "error_code": "PREVIEW_PAYLOAD_MISMATCH"})),
        Ok(json!({
            "phase": "APPLY",
            "preview_id": preview_uuid,
            "request_id": "req-pb-d947",
            "policy_rev": 11,
            "global_policy_revision": 2,
            "summary": {"selected": 2, "total": 2, "updated": 1, "unchanged": 0, "applied": 1, "skipped": 1, "scope_changed": 1, "unsupported": 0, "conflict": 0, "failed": 0},
            "results": [
                {"device_key": d1, "status": "UPDATED", "applied": true, "changed": true, "policy_applied_rev": 10, "policy_delivery": {"state": "PENDING_DELIVERY", "sent_rev": 10, "received_rev": 10, "applied_rev": 10, "target_policy_rev": 11, "device_policy_revision": 2}},
                {"device_key": d2, "status": "SKIPPED_SCOPE_CHANGED", "error_code": "SKIPPED_SCOPE_CHANGED", "reason": "SCOPE_ASSET_STATE_MISMATCH", "applied": false}
            ]
        })),
    ]);
    let client = V2Client::new(&api);
    let mut session = PolicyBatchSession::new(targets, "sync d94766825")
        .unwrap()
        .with_request_id("req-pb-d947")
        .unwrap();
    let prev = session.run_preview(&client).unwrap();
    assert_eq!(prev.preview_id.as_deref(), Some(preview_uuid));
    assert_eq!(session.preview_id(), Some(preview_uuid));

    assert_eq!(session.run_apply(&client), Err(ApiError::PreviewExpired));
    assert_eq!(session.run_apply(&client), Err(ApiError::PreviewPayloadMismatch));
    let applied = session.run_apply(&client).unwrap();
    assert_eq!(applied.saved_count(), 1);
    assert_eq!(applied.applied_on_device_count(), 0, "saved on server != applied on device yet");
    assert_eq!(applied.scope_changed_devices().len(), 1);
    assert_eq!(applied.scope_changed_devices()[0].status, PolicyBatchItemStatus::SkippedScopeChanged);

    let calls = api.calls.borrow();
    assert_eq!(calls[1].1["preview_id"], preview_uuid);
    assert_eq!(calls[2].1["preview_id"], preview_uuid);
    assert_eq!(calls[3].1["preview_id"], preview_uuid);
    assert_eq!(calls[3].1["request_id"], "req-pb-d947");
}

#[test]
fn g2_add_asset_payload_atomic_for_all_four_states_and_valid_exteriors() {
    use supra_pda_manager_core::relay::add_asset_payload;

    let states = [
        AssetState::Available,
        AssetState::LentOut,
        AssetState::DamagedAtDc,
        AssetState::SentForRepair,
    ];
    let exteriors = [
        (Exterior::Good, "INTACT"),
        (Exterior::ScreenBroken, "SCREEN_BROKEN"),
    ];

    for state in states {
        for (ext, cond) in exteriors {
            let payload = add_asset_payload(
                "SN-G2-001",
                cond,
                "ghi chú kiểm thử",
                Some(state.wire()),
                Some(ext.wire()),
            );
            assert_eq!(payload["serial"], "SN-G2-001");
            assert_eq!(payload["model"], "");
            assert_eq!(payload["note"], "ghi chú kiểm thử");
            assert_eq!(payload["asset_state"], state.wire());
            assert_eq!(payload["exterior"], ext.wire());
            let cs = payload["condition_state"].as_str().unwrap();
            // Verify Backend ed1581b8f invariants:
            // 1. (condition_state == SCREEN_BROKEN) == (exterior == SCREEN_BROKEN)
            assert_eq!(cs == "SCREEN_BROKEN", ext == Exterior::ScreenBroken);
            // 2. condition_state == DAMAGED is forbidden for AVAILABLE / LENT_OUT
            assert!(!(cs == "DAMAGED" && matches!(state, AssetState::Available | AssetState::LentOut)));
        }
    }

    // Contradictory combinations are normalized so Backend ed1581b8f never returns 400
    let p_avail_dmg = add_asset_payload("SN-1", "DAMAGED", "", Some("AVAILABLE"), Some("GOOD"));
    assert_eq!(p_avail_dmg["condition_state"], "INTACT");
    assert_eq!(p_avail_dmg["asset_state"], "AVAILABLE");
    assert_eq!(p_avail_dmg["exterior"], "GOOD");

    let p_lent_dmg = add_asset_payload("SN-2", "DAMAGED", "", Some("LENT_OUT"), Some("INTACT"));
    assert_eq!(p_lent_dmg["condition_state"], "INTACT");
    assert_eq!(p_lent_dmg["exterior"], "GOOD");

    let p_broken_alias = add_asset_payload("SN-3", "DAMAGED", "", Some("DAMAGED_SENT_REPAIR"), Some("BROKEN_SCREEN"));
    assert_eq!(p_broken_alias["asset_state"], "SENT_FOR_REPAIR");
    assert_eq!(p_broken_alias["exterior"], "SCREEN_BROKEN");
    assert_eq!(p_broken_alias["condition_state"], "SCREEN_BROKEN");
}

#[test]
fn pack1_m6_inventory_beta_is_protected_and_app_results_deserialize() {
    assert!(is_protected_package("cd.cc.supra.inventory.beta"));
    let err = validate_package_deny(&["cd.cc.supra.inventory.beta".to_owned()]);
    assert!(matches!(err, Err(ApiError::ProtectedPackageForbidden(ref p)) if p == "cd.cc.supra.inventory.beta"));

    let resp: supra_pda_manager_core::v2_contract::PolicyBatchResponse = serde_json::from_value(json!({
        "phase": "PREVIEW",
        "preview_id": "11111111-2222-3333-4444-555555555555",
        "policy_rev": 5,
        "summary": {"selected": 1, "total": 1, "ready": 1},
        "results": [{
            "device_key": key_hex('a'),
            "status": "READY",
            "applied": false,
            "will_change": true,
            "app_results": [{
                "package_name": "com.supra.sft",
                "action": "ALLOW",
                "status": "WILL_CHANGE",
                "reason": "STATE_CHANGE",
                "will_change": true
            }]
        }]
    })).expect("deserialize preview with app_results");
    assert_eq!(resp.results[0].app_results.len(), 1);
    assert_eq!(resp.results[0].app_results[0].package_name, "com.supra.sft");
    assert_eq!(resp.results[0].app_results[0].status, "WILL_CHANGE");
}

#[test]
fn pack1_m2_store_returned_by_migrates_and_persists_through_journal_and_archive() {
    use supra_pda_manager_core::store::{Apply, LoanEvent, Store};
    let mut store = Store::open(":memory:").unwrap();
    let d1 = key_hex('d');
    assert_eq!(
        store.apply_loan(&LoanEvent {
            id: "ev-b1", device: &d1, revision: 1, session: "sess-1",
            employee: "NV001", name: "Test User", contractor: "NCC", at: 1000, returned: false, returned_by: "",
        }).unwrap(),
        Apply::Applied
    );
    assert_eq!(
        store.apply_loan(&LoanEvent {
            id: "ev-r1", device: &d1, revision: 2, session: "sess-1",
            employee: "NV001", name: "Test User", contractor: "NCC", at: 2000, returned: true, returned_by: "tamnv2 kích Launcher",
        }).unwrap(),
        Apply::Applied
    );
    store.apply_archive(&[json!({
        "session": "sess-2", "device_key": d1, "serial": "SN-01",
        "employee": "NV002", "name": "Picker Two", "contractor": "NCC",
        "borrowed_at": 3000, "returned_at": 4000, "broken": 0, "revision": 5,
        "returned_by": "Picker nhập OTP"
    })]).unwrap();
    let rows = store.journal_rows().unwrap();
    let r1 = rows.iter().find(|r| r["session"] == "sess-1").unwrap();
    let r2 = rows.iter().find(|r| r["session"] == "sess-2").unwrap();
    assert_eq!(r1["returned_by"], "tamnv2 kích Launcher");
    assert_eq!(r2["returned_by"], "Picker nhập OTP");
}

#[test]
fn pack1_m9_auto_size_pda_layout_roundtrips() {
    use supra_pda_manager_core::ui_prefs::Layout;
    let mut layout = Layout::default();
    layout.auto_size_pda = true;
    let parsed = Layout::from_json(&layout.to_json());
    assert!(parsed.auto_size_pda);
}
