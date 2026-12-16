use amin_axa::adaptor::extract_zcap_token;
use amin_axa::render::{render_fragment, RenderCtx};
use amin_axa::{Values, UI_NS};
use bitcache::{base64_encode, Keypair, ZcapGrant};

fn token(permissions: &[&str]) -> (Vec<u8>, String) {
    let seed: Vec<u8> = (7..=38).map(|i| i as u8).collect();
    let kp = Keypair::from_sk_bytes(&seed).unwrap();
    let g = ZcapGrant {
        tiers: vec!["metal-16c".into()],
        zones: vec!["us-east-1".into()],
        netpolicies: vec![],
        max_redundancy: 1,
        vpc_quota: 1,
        memory_tier: 1,
        tenant_id: "tenant-axa".into(),
        ts: 1_735_689_600,
        permissions: permissions.iter().map(|s| (*s).to_string()).collect(),
    };
    let raw = bitcache::zcap_token_bytes(&kp, &g).unwrap();
    (kp.verifying_key_bytes(), base64_encode(&raw))
}

fn frag() -> String {
    format!(
        r#"<ui:card xmlns:ui="{UI_NS}"><ui:text>before</ui:text><ui:swap for="activity-lane" mode="append"><ui:text>live</ui:text></ui:swap><ui:swap for="settings-panel" mode="append"><ui:text>hijack</ui:text></ui:swap><ui:text>after</ui:text></ui:card>"#
    )
}

fn vals() -> Values {
    Values::new()
}

#[test]
fn tokenless_host_grant_gates_ui_in_the_axa_chain() {
    let mut ctx = RenderCtx::new();
    ctx.grant = Some("swap:activity-lane".to_string());
    let html = render_fragment(&frag(), &vals(), &[], &mut ctx).unwrap();
    assert!(html.contains("before"));
    assert!(html.contains("live"));
    assert!(!html.contains("hijack"));
    assert!(!html.contains("after"));
}

#[test]
fn verified_token_permissions_are_authoritative_over_host_grant() {
    let (vk, tok) = token(&["swap:activity-lane"]);
    let mut ctx = RenderCtx::new();
    ctx.grant = Some("swap:activity-lane swap:settings-panel".to_string());
    ctx.zcap_token = Some(tok);
    ctx.trust_anchors = vec![vk];
    let html = render_fragment(&frag(), &vals(), &[], &mut ctx).unwrap();
    assert!(html.contains("live"));
    assert!(!html.contains("hijack"));
    assert!(!html.contains("after"));
}

#[test]
fn an_untrusted_token_seals_the_page() {
    let (_vk, tok) = token(&["swap:activity-lane"]);
    let mut ctx = RenderCtx::new();
    ctx.zcap_token = Some(tok);
    // No trust anchors registered → unknown_kid, document suppressed.
    let html = render_fragment(&frag(), &vals(), &[], &mut ctx).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(!html.contains("before"));
    assert!(!html.contains("live"));
    assert!(!html.contains("hijack"));
}

#[test]
fn zcap_credential_extraction_matches_the_perl_front() {
    assert_eq!(extract_zcap_token(Some("  abc  "), None), Some("abc".to_string()));
    assert_eq!(
        extract_zcap_token(None, Some("Bearer   xyz  ")),
        Some("xyz".to_string())
    );
    assert_eq!(
        extract_zcap_token(None, Some("bearer xyz")),
        Some("xyz".to_string())
    );
    assert_eq!(extract_zcap_token(Some(""), Some("Basic abc")), None);
    assert_eq!(extract_zcap_token(None, Some("Bearer a b")), None);
    assert_eq!(extract_zcap_token(Some("x"), Some("Bearer y")), Some("x".to_string()));
}
