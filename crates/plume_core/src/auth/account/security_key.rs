//! Sign-in second factor for Apple IDs protected by physical security keys.
//!
//! When an Apple ID has security keys, Apple refuses SMS and device codes for
//! clients it does not trust (every 2FA call answers 403) and only accepts a
//! WebAuthn assertion from one of the enrolled keys ("HSA2" security-key
//! factor). The exchange, after the normal SRP step:
//!
//! 1. `GET https://gsa.apple.com/auth` (HTML). The page embeds a
//!    `<script class="boot_args">` JSON document whose
//!    `direct[.twoSV].fsaVerification.fsaChallenge` holds `challenge`,
//!    `rpId` and `keyHandles`.
//! 2. The key signs `clientDataJSON` (`webauthn.get`, origin
//!    `https://gsa.apple.com`) over CTAP2 (USB).
//! 3. `POST https://gsa.apple.com/auth/verify/security/key` with the
//!    assertion. 200, 204 or 250 mean accepted.
//! 4. GrandSlam SRP runs again and now completes without 2FA.
//!
//! Reference: FindMy.py PR #267 (tested with a real account and a YubiKey).

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

use crate::Error;
use crate::auth::Account;

const AUTH_PAGE: &str = "https://gsa.apple.com/auth";
const VERIFY_KEY: &str = "https://gsa.apple.com/auth/verify/security/key";
pub const SECURITY_KEY_ORIGIN: &str = "https://gsa.apple.com";

/// A security-key challenge from Apple's `/auth` page.
#[derive(Clone)]
pub struct SecurityKeyChallenge {
    pub challenge: Vec<u8>,
    pub rp_id: String,
    pub key_handles: Vec<Vec<u8>>,
    /// `scnt` / `X-Apple-ID-Session-Id` from the page, sent back with the assertion.
    continuation: Vec<(HeaderName, HeaderValue)>,
}

impl std::fmt::Debug for SecurityKeyChallenge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never print the challenge or credential ids.
        f.debug_struct("SecurityKeyChallenge")
            .field("rp_id", &self.rp_id)
            .field("keys", &self.key_handles.len())
            .finish()
    }
}

/// The authenticator's answer to a [`SecurityKeyChallenge`].
pub struct SecurityKeyAssertion {
    pub credential_id: Vec<u8>,
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_handle: Option<Vec<u8>>,
}

impl SecurityKeyChallenge {
    /// The exact `clientDataJSON` the key must sign.
    pub fn client_data_json(&self) -> Vec<u8> {
        let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&self.challenge);
        format!(
            r#"{{"type":"webauthn.get","challenge":"{challenge}","origin":"{SECURITY_KEY_ORIGIN}","crossOrigin":false}}"#
        )
        .into_bytes()
    }
}

fn decode_b64(value: &str) -> Option<Vec<u8>> {
    let normalized: String = value
        .trim_end_matches('=')
        .chars()
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(normalized)
        .ok()
}

fn no_pad(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes)
}

/// Pulls the JSON out of `<script ... class="boot_args" ...>...</script>`.
fn boot_args(html: &str) -> Option<Value> {
    let re = regex::Regex::new(r#"(?s)<script[^>]*class="boot_args"[^>]*>(.*?)</script>"#).ok()?;
    let mut matches = re.captures_iter(html);
    let body = matches.next()?.get(1)?.as_str().trim().to_string();
    if matches.next().is_some() {
        return None;
    }
    serde_json::from_str(&body).ok()
}

/// Lists the keys (not values) of a JSON object, for logging the page schema
/// without leaking anything.
fn keys_of(v: Option<&Value>) -> String {
    match v.and_then(|v| v.as_object()) {
        Some(o) => o.keys().cloned().collect::<Vec<_>>().join(","),
        None => "-".into(),
    }
}

/// Finds a security-key challenge in the `/auth` page's boot args.
pub(crate) fn parse_challenge(html: &str) -> Result<Option<SecurityKeyChallenge>, String> {
    let Some(boot) = boot_args(html) else {
        return Err("the sign-in page has no boot_args document".into());
    };
    let direct = boot.get("direct");
    let two_sv = direct
        .and_then(|d| d.get("twoSV"))
        .or(direct)
        .ok_or("the sign-in page has no 2FA document")?;
    log::debug!(
        "2FA page schema: direct=[{}] twoSV=[{}] authFactors={:?}",
        keys_of(direct),
        keys_of(Some(two_sv)),
        two_sv.get("authFactors")
    );
    let Some(fsa) = two_sv
        .get("fsaVerification")
        .and_then(|v| v.get("fsaChallenge"))
    else {
        return Ok(None);
    };
    let challenge = fsa
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(decode_b64)
        .ok_or("the security-key challenge is missing or malformed")?;
    let rp_id = fsa
        .get("rpId")
        .and_then(Value::as_str)
        .unwrap_or("apple.com")
        .to_string();
    if rp_id != "apple.com" && rp_id != "gsa.apple.com" {
        return Err(format!("unexpected security-key relying party {rp_id}"));
    }
    let key_handles: Vec<Vec<u8>> = match fsa.get("keyHandles") {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .filter_map(decode_b64)
            .collect(),
        Some(Value::String(s)) => s.split(',').filter_map(decode_b64).collect(),
        _ => Vec::new(),
    };
    if challenge.len() < 16 || key_handles.is_empty() {
        return Err("the security-key challenge is incomplete".into());
    }
    Ok(Some(SecurityKeyChallenge {
        challenge,
        rp_id,
        key_handles,
        continuation: Vec::new(),
    }))
}

impl Account {
    /// Reads Apple's 2FA page and returns its security-key challenge, if the
    /// account uses security keys.
    pub async fn security_key_challenge(&self) -> Result<Option<SecurityKeyChallenge>, Error> {
        let mut headers = self.build_2fa_headers(true).await;
        headers.remove("Content-Type");
        headers.insert(
            "Accept",
            HeaderValue::from_static("text/html,application/xhtml+xml,*/*;q=0.8"),
        );

        let res = self.client.get(AUTH_PAGE).headers(headers).send().await?;
        let status = res.status().as_u16();
        let continuation = continuation_headers(res.headers());
        let html = res.text().await?;
        log::debug!(
            "2FA page: HTTP {status}, {} bytes, continuation headers: {}",
            html.len(),
            continuation.len()
        );
        if !(200..300).contains(&status) {
            return Err(Error::AuthSrpWithMessage(
                status as i64,
                format!("Apple refused the 2FA page (HTTP {status})"),
            ));
        }
        match parse_challenge(&html) {
            Ok(Some(mut c)) => {
                c.continuation = continuation;
                log::info!(
                    "Apple asks for a security key ({} key(s) enrolled)",
                    c.key_handles.len()
                );
                Ok(Some(c))
            }
            Ok(None) => Ok(None),
            Err(e) => {
                log::debug!("No security-key challenge: {e}");
                Ok(None)
            }
        }
    }

    /// Sends the key's assertion to Apple. On success, run SRP again.
    pub async fn submit_security_key(
        &self,
        challenge: &SecurityKeyChallenge,
        assertion: &SecurityKeyAssertion,
    ) -> Result<(), Error> {
        if !challenge.key_handles.contains(&assertion.credential_id) {
            return Err(Error::AuthSrpWithMessage(
                0,
                "The security key answered with a credential Apple did not ask for".into(),
            ));
        }
        let body = serde_json::json!({
            "challenge": no_pad(&challenge.challenge),
            "clientData": STANDARD.encode(&assertion.client_data_json),
            "signatureData": STANDARD.encode(&assertion.signature),
            "authenticatorData": STANDARD.encode(&assertion.authenticator_data),
            "userHandle": no_pad(assertion.user_handle.as_deref().unwrap_or_default()),
            "credentialID": no_pad(&assertion.credential_id),
            "rpId": challenge.rp_id,
        });

        let mut headers: HeaderMap = self.build_2fa_headers(true).await;
        for (k, v) in &challenge.continuation {
            headers.insert(k.clone(), v.clone());
        }
        headers.insert("Origin", HeaderValue::from_static(SECURITY_KEY_ORIGIN));
        headers.insert(
            "Referer",
            HeaderValue::from_static("https://gsa.apple.com/auth"),
        );

        let res = self
            .client
            .post(VERIFY_KEY)
            .headers(headers)
            .json(&body)
            .send()
            .await?;
        let status = res.status().as_u16();
        log::debug!("Security-key verify: HTTP {status}");
        if matches!(status, 200 | 204 | 250) {
            Ok(())
        } else {
            let text = res.text().await.unwrap_or_default();
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| {
                    v.get("service_errors")?
                        .as_array()?
                        .first()?
                        .get("message")?
                        .as_str()
                        .map(str::to_string)
                })
                .unwrap_or_else(|| format!("HTTP {status}"));
            Err(Error::AuthSrpWithMessage(
                status as i64,
                format!("Apple rejected the security key: {msg}"),
            ))
        }
    }
}

fn continuation_headers(h: &HeaderMap) -> Vec<(HeaderName, HeaderValue)> {
    ["scnt", "x-apple-id-session-id"]
        .iter()
        .filter_map(|n| Some((HeaderName::from_static(n), h.get(*n)?.clone())))
        .collect()
}

/// Asks the USB security key to sign Apple's challenge. Blocks until the key
/// is touched (up to about 60 seconds); call it off the async runtime.
#[cfg(all(feature = "security-key", target_os = "macos"))]
pub fn sign_with_usb_key(challenge: &SecurityKeyChallenge) -> Result<SecurityKeyAssertion, Error> {
    use ctap_hid_fido2::fidokey::GetAssertionArgsBuilder;
    use ctap_hid_fido2::{FidoKeyHidFactory, LibCfg};
    use std::time::{Duration, Instant};

    let fail = |m: String| Error::AuthSrpWithMessage(0, m);
    let mut cfg = LibCfg::init();
    cfg.enable_keep_alive_msg = false;

    // Wait for a key to be plugged in.
    let deadline = Instant::now() + Duration::from_secs(60);
    let device = loop {
        match FidoKeyHidFactory::create(&cfg) {
            Ok(d) => break d,
            Err(e) if Instant::now() < deadline => {
                log::debug!("Waiting for a security key: {e}");
                std::thread::sleep(Duration::from_millis(500));
            }
            Err(e) => {
                return Err(fail(format!(
                    "No security key found: {e}. Plug in one key and try again."
                )));
            }
        }
    };

    let client_data_json = challenge.client_data_json();
    // ctap-hid-fido2 hashes this argument itself: clientDataHash = SHA-256(clientDataJSON).
    let mut builder =
        GetAssertionArgsBuilder::new(&challenge.rp_id, &client_data_json).without_pin_and_uv();
    for id in &challenge.key_handles {
        builder = builder.add_credential_id(id);
    }
    let args = builder.build();
    log::info!("Touch your security key to finish signing in");
    let assertions = device
        .get_assertion_with_args(&args)
        .map_err(|e| fail(format!("The security key did not sign in: {e}")))?;
    let a = assertions
        .into_iter()
        .next()
        .ok_or_else(|| fail("The security key returned no answer".into()))?;

    Ok(SecurityKeyAssertion {
        credential_id: a.credential_id,
        client_data_json,
        authenticator_data: a.auth_data,
        signature: a.signature,
        user_handle: if a.user.id.is_empty() {
            None
        } else {
            Some(a.user.id)
        },
    })
}

#[cfg(not(all(feature = "security-key", target_os = "macos")))]
pub fn sign_with_usb_key(_challenge: &SecurityKeyChallenge) -> Result<SecurityKeyAssertion, Error> {
    Err(Error::AuthSrpWithMessage(
        0,
        "This Apple ID uses security keys, which this build does not support".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(inner: &str) -> String {
        format!(
            r#"<html><head><script type="application/json" class="boot_args">{inner}</script></head></html>"#
        )
    }

    #[test]
    fn parses_nested_challenge() {
        let html = page(
            r#"{"direct":{"twoSV":{"authFactors":["fsa2_hsa2","sms"],"fsaVerification":{"fsaChallenge":{"challenge":"AAECAwQFBgcICQoLDA0ODw","rpId":"apple.com","keyHandles":["qrvM3e7_","ESIz"]}}}}}"#,
        );
        let c = parse_challenge(&html).unwrap().unwrap();
        assert_eq!(c.challenge, (0u8..16).collect::<Vec<_>>());
        assert_eq!(c.rp_id, "apple.com");
        assert_eq!(
            c.key_handles,
            vec![
                vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
                vec![0x11, 0x22, 0x33]
            ]
        );
        let cd: Value = serde_json::from_slice(&c.client_data_json()).unwrap();
        assert_eq!(cd["type"], "webauthn.get");
        assert_eq!(cd["origin"], "https://gsa.apple.com");
        assert_eq!(cd["challenge"], "AAECAwQFBgcICQoLDA0ODw");
    }

    #[test]
    fn parses_direct_challenge() {
        let html = page(
            r#"{"direct":{"fsaVerification":{"fsaChallenge":{"challenge":"AAECAwQFBgcICQoLDA0ODw==","rpId":"apple.com","keyHandles":"qrvM,ESIz"}}}}"#,
        );
        let c = parse_challenge(&html).unwrap().unwrap();
        assert_eq!(c.key_handles.len(), 2);
    }

    #[test]
    fn no_challenge_for_code_accounts() {
        let html =
            page(r#"{"direct":{"twoSV":{"authFactors":["sms"],"phoneNumberVerification":{}}}}"#);
        assert!(parse_challenge(&html).unwrap().is_none());
    }

    #[test]
    fn rejects_foreign_rp() {
        let html = page(
            r#"{"direct":{"fsaVerification":{"fsaChallenge":{"challenge":"AAECAwQFBgcICQoLDA0ODw","rpId":"evil.com","keyHandles":["ESIz"]}}}}"#,
        );
        assert!(parse_challenge(&html).is_err());
    }
}
