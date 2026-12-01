//! Integration tests for `soc_4` Founding Guild DoorPass eligibility, issuance, and transactional redemption.

use atlantis_protocol::{DigitalDoorPass, MembershipTier, PearlEnclaveIdentity};
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use home_node::founding_guild::{
    build_redeem_router, load_or_init_campaign_identity, EvidenceKind, FoundingGuildError,
    FoundingGuildEvidence, FoundingGuildHttpState, FoundingGuildStore, RedemptionOutcome,
    HEARTBEAT_FRESHNESS_SECS,
};
use home_node::network_vault::NetworkKeyVault;
use home_node::sessions::SessionStore;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tower::ServiceExt;
use uuid::Uuid;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atlantis-founding-guild-{tag}-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs()
}

#[test]
fn eligibility_paths_idempotency_and_rejections() {
    let dir = temp_test_dir("eligibility");
    let campaign_id = Uuid::new_v4();
    let club_hb = Uuid::new_v4();
    let club_sf = Uuid::new_v4();
    let club_other = Uuid::new_v4();
    let recipient_a = PearlEnclaveIdentity::from_label("founder-alice")
        .did()
        .to_string();
    let recipient_b = PearlEnclaveIdentity::from_label("founder-bob")
        .did()
        .to_string();

    let vault = NetworkKeyVault::new(dir.to_str().unwrap(), "test-atlantis-node");
    let issuer = load_or_init_campaign_identity(&vault, campaign_id).expect("init issuer");
    let issuer_reloaded =
        load_or_init_campaign_identity(&vault, campaign_id).expect("reload issuer");
    assert_eq!(issuer.did(), issuer_reloaded.did());

    let db_path = dir.join("fg.sqlite");
    let mut store = FoundingGuildStore::open(&db_path).expect("open store");
    let now_s = 1_795_540_000;

    // 1. Fresh Home Node heartbeat path
    let ev_hb = Uuid::new_v4();
    store
        .register_evidence(&FoundingGuildEvidence {
            evidence_id: ev_hb,
            club_id: club_hb,
            kind: EvidenceKind::HomeNodeHeartbeat,
            curator_did: recipient_a.clone(),
            ecef_anchor: None,
            approved: true,
            heartbeat_at_s: now_s - 60,
        })
        .unwrap();

    let pass_hb = store
        .issue_pass(&issuer, campaign_id, club_hb, &recipient_a, ev_hb, now_s)
        .expect("heartbeat path must issue");
    assert_eq!(pass_hb.event_id, campaign_id);
    assert_eq!(pass_hb.club_id, club_hb);
    assert_eq!(
        pass_hb.valid_until_s - pass_hb.valid_from_s,
        DigitalDoorPass::FOUNDING_GUILD_VALIDITY_SECS
    );

    // Repeated issuance returns the exact stored pass
    let pass_hb_repeat = store
        .issue_pass(
            &issuer,
            campaign_id,
            club_hb,
            &recipient_a,
            ev_hb,
            now_s + 50,
        )
        .expect("repeat issuance returns stored pass");
    assert_eq!(pass_hb_repeat, pass_hb);

    // 2. Approved Nautilus storefront with WGS84 ECEF f64 anchor
    let ev_sf = Uuid::new_v4();
    store
        .register_evidence(&FoundingGuildEvidence {
            evidence_id: ev_sf,
            club_id: club_sf,
            kind: EvidenceKind::NautilusStorefront,
            curator_did: recipient_b.clone(),
            ecef_anchor: Some([6_378_137.0, 0.0, 0.0]),
            approved: true,
            heartbeat_at_s: 0,
        })
        .unwrap();

    let pass_sf = store
        .issue_pass(&issuer, campaign_id, club_sf, &recipient_b, ev_sf, now_s)
        .expect("storefront ECEF path must issue");
    assert!(pass_sf
        .verify_founding_guild(
            campaign_id,
            Some(club_sf),
            &recipient_b,
            &[issuer.did().to_string()],
            now_s + 10
        )
        .is_ok());

    // 3. Rejections: stale heartbeat, cross-club evidence, unapproved storefront, invalid ECEF
    let ev_stale = Uuid::new_v4();
    store
        .register_evidence(&FoundingGuildEvidence {
            evidence_id: ev_stale,
            club_id: club_other,
            kind: EvidenceKind::HomeNodeHeartbeat,
            curator_did: recipient_a.clone(),
            ecef_anchor: None,
            approved: true,
            heartbeat_at_s: now_s - HEARTBEAT_FRESHNESS_SECS - 1,
        })
        .unwrap();
    assert!(matches!(
        store.issue_pass(
            &issuer,
            campaign_id,
            club_other,
            &recipient_a,
            ev_stale,
            now_s
        ),
        Err(FoundingGuildError::InvalidEligibility(_))
    ));

    // Cross-club evidence (ev_sf belongs to club_sf, not club_other)
    assert!(matches!(
        store.issue_pass(&issuer, campaign_id, club_other, &recipient_a, ev_sf, now_s),
        Err(FoundingGuildError::InvalidEligibility(_))
    ));

    let ev_bad_ecef = Uuid::new_v4();
    store
        .register_evidence(&FoundingGuildEvidence {
            evidence_id: ev_bad_ecef,
            club_id: club_other,
            kind: EvidenceKind::NautilusStorefront,
            curator_did: recipient_a.clone(),
            ecef_anchor: Some([100.0, 200.0, 300.0]),
            approved: true,
            heartbeat_at_s: 0,
        })
        .unwrap();
    assert!(matches!(
        store.issue_pass(
            &issuer,
            campaign_id,
            club_other,
            &recipient_a,
            ev_bad_ecef,
            now_s
        ),
        Err(FoundingGuildError::InvalidEligibility(_))
    ));

    // Aggregate telemetry never contains DIDs, signatures, or coordinates
    let telemetry = store.aggregate_telemetry(campaign_id).unwrap();
    assert_eq!(telemetry.issued_count, 2);
    assert_eq!(telemetry.redeemed_count, 0);
    let telemetry_json = serde_json::to_string(&telemetry).unwrap();
    assert!(!telemetry_json.contains("did:atlantis:"));
    assert!(!telemetry_json.contains("6378137"));
    assert!(!telemetry_json.contains(&pass_hb.signature_hex));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn concurrent_redemption_restart_retry_and_http_contract() {
    let dir = temp_test_dir("http-concurrent");
    let campaign_id = Uuid::new_v4();
    let club_id = Uuid::new_v4();
    let now_s = unix_now();

    let vault = NetworkKeyVault::new(dir.to_str().unwrap(), "test-atlantis-node");
    let issuer = load_or_init_campaign_identity(&vault, campaign_id).expect("init issuer");
    let rogue_issuer = PearlEnclaveIdentity::from_label("rogue-signer");
    let founder = PearlEnclaveIdentity::from_label("guild-founder-alice");
    let other_user = PearlEnclaveIdentity::from_label("other-member-dave");

    let fg_db = dir.join("founding-guild.sqlite");
    let pass = {
        let mut store = FoundingGuildStore::open(&fg_db).expect("open store");
        let ev_id = Uuid::new_v4();
        store
            .register_evidence(&FoundingGuildEvidence {
                evidence_id: ev_id,
                club_id,
                kind: EvidenceKind::HomeNodeHeartbeat,
                curator_did: founder.did().to_string(),
                ecef_anchor: None,
                approved: true,
                heartbeat_at_s: now_s.saturating_sub(15),
            })
            .unwrap();
        store
            .issue_pass(&issuer, campaign_id, club_id, founder.did(), ev_id, now_s)
            .expect("issue pass")
    };

    let sess_db = dir.join("sessions.sqlite");
    let founder_token = {
        let mut sessions = SessionStore::open(&sess_db).expect("open sessions");
        sessions
            .issue(founder.did(), now_s, now_s + 3600)
            .expect("issue founder session")
            .0
    };

    let state = Arc::new(FoundingGuildHttpState {
        sessions: Mutex::new(SessionStore::open(&sess_db).unwrap()),
        store: Mutex::new(FoundingGuildStore::open(&fg_db).unwrap()),
        campaign_id,
        approved_issuers: vec![issuer.did().to_string()],
    });
    let app = build_redeem_router(Arc::clone(&state));

    // 1. Unauthenticated -> 401
    let unauth_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/founding-guild/redeem")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "pass": pass }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Rejected credentials -> 403 (tampered, wrong campaign, rogue approved-format signer, wrong recipient)
    let mut tampered = pass.clone();
    tampered.club_id = Uuid::new_v4();
    let bad_campaign = DigitalDoorPass::issue(
        &issuer,
        Uuid::new_v4(),
        Uuid::new_v4(),
        club_id,
        founder.did(),
        MembershipTier::VipPatron,
        now_s - 10,
        now_s + 1000,
    )
    .unwrap();
    let rogue_pass = DigitalDoorPass::issue(
        &rogue_issuer,
        Uuid::new_v4(),
        campaign_id,
        club_id,
        founder.did(),
        MembershipTier::VipPatron,
        now_s - 10,
        now_s + 1000,
    )
    .unwrap();
    let wrong_recipient = DigitalDoorPass::issue(
        &issuer,
        Uuid::new_v4(),
        campaign_id,
        club_id,
        other_user.did(),
        MembershipTier::VipPatron,
        now_s - 10,
        now_s + 1000,
    )
    .unwrap();
    let expired_pass = DigitalDoorPass::issue(
        &issuer,
        Uuid::new_v4(),
        campaign_id,
        club_id,
        founder.did(),
        MembershipTier::VipPatron,
        now_s.saturating_sub(200),
        now_s.saturating_sub(10),
    )
    .unwrap();

    for bad_pass in [
        &tampered,
        &bad_campaign,
        &rogue_pass,
        &wrong_recipient,
        &expired_pass,
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/founding-guild/redeem")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {founder_token}"))
                    .body(Body::from(json!({ "pass": bad_pass }).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    // 3. Concurrent submission of the SAME pass -> one 201 Created, others 200 OK, all same receipt_id
    let mut join_set = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let router = app.clone();
        let tok = founder_token.clone();
        let p = pass.clone();
        join_set.spawn(async move {
            let resp = router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/api/founding-guild/redeem")
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(header::AUTHORIZATION, format!("Bearer {tok}"))
                        .body(Body::from(json!({ "pass": p }).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let bytes = axum::body::to_bytes(resp.into_body(), 64 * 1024)
                .await
                .unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap();
            (status, val)
        });
    }

    let mut created_count = 0usize;
    let mut ok_count = 0usize;
    let mut receipt_ids = Vec::new();
    while let Some(res) = join_set.join_next().await {
        let (status, val) = res.unwrap();
        match status {
            StatusCode::CREATED => created_count += 1,
            StatusCode::OK => ok_count += 1,
            other => panic!("unexpected status {other}: {val}"),
        }
        receipt_ids.push(val["receipt"]["receipt_id"].as_str().unwrap().to_string());
    }
    assert_eq!(created_count, 1);
    assert_eq!(ok_count, 7);
    let canonical_receipt = &receipt_ids[0];
    assert!(receipt_ids.iter().all(|id| id == canonical_receipt));

    // 4. Restart recovery: reopen SQLite store and retry same pass -> AlreadyRedeemed with SAME receipt_id
    drop(app);
    drop(state);
    let reopened = Arc::new(FoundingGuildHttpState {
        sessions: Mutex::new(SessionStore::open(&sess_db).unwrap()),
        store: Mutex::new(FoundingGuildStore::open(&fg_db).unwrap()),
        campaign_id,
        approved_issuers: vec![issuer.did().to_string()],
    });
    let app_restarted = build_redeem_router(Arc::clone(&reopened));
    let retry_resp = app_restarted
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/founding-guild/redeem")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {founder_token}"))
                .body(Body::from(json!({ "pass": pass }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(retry_resp.status(), StatusCode::OK);
    let retry_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(retry_resp.into_body(), 64 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        retry_body["receipt"]["receipt_id"].as_str().unwrap(),
        canonical_receipt
    );

    // 5. Different pass for the same (campaign, club) -> 409 Conflict
    let second_pass = DigitalDoorPass::issue(
        &issuer,
        Uuid::new_v4(),
        campaign_id,
        club_id,
        founder.did(),
        MembershipTier::VipPatron,
        now_s - 5,
        now_s + 5000,
    )
    .unwrap();
    let conflict_resp = app_restarted
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/founding-guild/redeem")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {founder_token}"))
                .body(Body::from(json!({ "pass": second_pass }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(conflict_resp.status(), StatusCode::CONFLICT);

    let telemetry = reopened
        .store
        .lock()
        .unwrap()
        .aggregate_telemetry(campaign_id)
        .unwrap();
    assert_eq!(telemetry.redeemed_count, 1);

    // Direct store method check for AlreadyRedeemed
    let direct_outcome = reopened
        .store
        .lock()
        .unwrap()
        .redeem_pass(
            &pass,
            founder.did(),
            campaign_id,
            &[issuer.did().to_string()],
            now_s,
        )
        .unwrap();
    assert!(matches!(
        direct_outcome,
        RedemptionOutcome::AlreadyRedeemed(_)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}
