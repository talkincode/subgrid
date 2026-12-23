//! Standards-compliant WebAuthn Level 2 Passkey registration and assertion
//! verification (ES256 / P-256) with zero external authenticator mocks.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ciborium::Value as CborValue;
use p256::EncodedPoint;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use subtle::ConstantTimeEq;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

const COSE_KTY_EC2: i128 = 2;
const COSE_ALG_ES256: i128 = -7;
const COSE_CRV_P256: i128 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebAuthnError {
    Base64(&'static str),
    Json(String),
    Cbor(String),
    InvalidType,
    ChallengeMismatch,
    OriginMismatch,
    RpIdMismatch,
    UserPresenceRequired,
    UserVerificationRequired,
    MissingAttestedCredentialData,
    UnsupportedAlgorithm,
    InvalidPublicKey,
    InvalidSignature,
    SignCountRollback,
}

impl fmt::Display for WebAuthnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base64(field) => write!(f, "invalid base64url in {field}"),
            Self::Json(e) => write!(f, "invalid clientDataJSON: {e}"),
            Self::Cbor(e) => write!(f, "invalid CBOR payload: {e}"),
            Self::InvalidType => f.write_str("unexpected clientDataJSON type"),
            Self::ChallengeMismatch => f.write_str("WebAuthn challenge mismatch"),
            Self::OriginMismatch => f.write_str("WebAuthn origin mismatch"),
            Self::RpIdMismatch => f.write_str("WebAuthn rpIdHash mismatch"),
            Self::UserPresenceRequired => f.write_str("authenticator user presence flag not set"),
            Self::UserVerificationRequired => {
                f.write_str("authenticator user verification flag not set")
            }
            Self::MissingAttestedCredentialData => {
                f.write_str("registration authData missing attested credential data")
            }
            Self::UnsupportedAlgorithm => {
                f.write_str("unsupported COSE key algorithm (expected ES256 / P-256)")
            }
            Self::InvalidPublicKey => f.write_str("invalid P-256 public key coordinates"),
            Self::InvalidSignature => f.write_str("WebAuthn signature verification failed"),
            Self::SignCountRollback => {
                f.write_str("authenticator signCount did not advance (possible cloned key)")
            }
        }
    }
}

impl std::error::Error for WebAuthnError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredPasskeyMaterial {
    pub alg: i64,
    pub x_b64: String,
    pub y_b64: String,
    pub sign_count: u32,
    pub backup_eligible: bool,
    pub backup_state: bool,
}

#[derive(Clone, Debug)]
pub struct VerifiedRegistration {
    pub credential_id: Vec<u8>,
    pub material: StoredPasskeyMaterial,
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

pub fn encode_b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_b64url(input: &str, field: &'static str) -> Result<Vec<u8>, WebAuthnError> {
    URL_SAFE_NO_PAD
        .decode(input.trim())
        .map_err(|_| WebAuthnError::Base64(field))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

fn verify_client_data(
    client_data_b64: &str,
    expected_type: &str,
    expected_challenge: &[u8; 32],
    expected_origin: &str,
) -> Result<Vec<u8>, WebAuthnError> {
    let raw = decode_b64url(client_data_b64, "clientDataJSON")?;
    let parsed: ClientData =
        serde_json::from_slice(&raw).map_err(|e| WebAuthnError::Json(e.to_string()))?;
    if parsed.kind != expected_type {
        return Err(WebAuthnError::InvalidType);
    }
    let expected_chg_b64 = encode_b64url(expected_challenge);
    if !bool::from(
        parsed
            .challenge
            .as_bytes()
            .ct_eq(expected_chg_b64.as_bytes()),
    ) {
        return Err(WebAuthnError::ChallengeMismatch);
    }
    if parsed.origin != expected_origin {
        return Err(WebAuthnError::OriginMismatch);
    }
    Ok(raw)
}

fn parse_cose_p256(bytes: &[u8]) -> Result<([u8; 32], [u8; 32]), WebAuthnError> {
    let val: CborValue =
        ciborium::from_reader(bytes).map_err(|e| WebAuthnError::Cbor(e.to_string()))?;
    let CborValue::Map(entries) = val else {
        return Err(WebAuthnError::Cbor("COSE key is not a CBOR map".to_owned()));
    };

    let mut kty: Option<i128> = None;
    let mut alg: Option<i128> = None;
    let mut crv: Option<i128> = None;
    let mut x: Option<Vec<u8>> = None;
    let mut y: Option<Vec<u8>> = None;

    for (k, v) in entries {
        let CborValue::Integer(key_int) = k else {
            continue;
        };
        let key_num = i128::from(key_int);
        match (key_num, v) {
            (1, CborValue::Integer(n)) => kty = Some(i128::from(n)),
            (3, CborValue::Integer(n)) => alg = Some(i128::from(n)),
            (-1, CborValue::Integer(n)) => crv = Some(i128::from(n)),
            (-2, CborValue::Bytes(b)) => x = Some(b),
            (-3, CborValue::Bytes(b)) => y = Some(b),
            _ => {}
        }
    }

    if kty != Some(COSE_KTY_EC2) || alg != Some(COSE_ALG_ES256) || crv != Some(COSE_CRV_P256) {
        return Err(WebAuthnError::UnsupportedAlgorithm);
    }
    let (Some(x), Some(y)) = (x, y) else {
        return Err(WebAuthnError::InvalidPublicKey);
    };
    if x.len() != 32 || y.len() != 32 {
        return Err(WebAuthnError::InvalidPublicKey);
    }
    let mut x_arr = [0u8; 32];
    let mut y_arr = [0u8; 32];
    x_arr.copy_from_slice(&x);
    y_arr.copy_from_slice(&y);

    // Validate point lies on the P-256 curve.
    let point = EncodedPoint::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
    VerifyingKey::from_encoded_point(&point).map_err(|_| WebAuthnError::InvalidPublicKey)?;

    Ok((x_arr, y_arr))
}

/// Verify a WebAuthn Passkey registration response (`navigator.credentials.create`).
pub fn verify_registration(
    expected_rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8; 32],
    client_data_b64: &str,
    attestation_object_b64: &str,
) -> Result<VerifiedRegistration, WebAuthnError> {
    let _client_data_raw = verify_client_data(
        client_data_b64,
        "webauthn.create",
        expected_challenge,
        expected_origin,
    )?;

    let att_raw = decode_b64url(attestation_object_b64, "attestationObject")?;
    let att_val: CborValue = ciborium::from_reader(att_raw.as_slice())
        .map_err(|e| WebAuthnError::Cbor(e.to_string()))?;
    let CborValue::Map(entries) = att_val else {
        return Err(WebAuthnError::Cbor(
            "attestationObject is not a CBOR map".to_owned(),
        ));
    };

    let mut auth_data: Option<Vec<u8>> = None;
    for (k, v) in entries {
        if let (CborValue::Text(key), CborValue::Bytes(bytes)) = (k, v)
            && key == "authData"
        {
            auth_data = Some(bytes);
            break;
        }
    }
    let auth_data =
        auth_data.ok_or_else(|| WebAuthnError::Cbor("missing authData field".to_owned()))?;
    if auth_data.len() < 55 {
        return Err(WebAuthnError::MissingAttestedCredentialData);
    }

    let expected_rp_hash = sha256(expected_rp_id.as_bytes());
    if !bool::from(auth_data[0..32].ct_eq(&expected_rp_hash)) {
        return Err(WebAuthnError::RpIdMismatch);
    }

    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err(WebAuthnError::UserPresenceRequired);
    }
    if (flags & FLAG_AT) == 0 {
        return Err(WebAuthnError::MissingAttestedCredentialData);
    }

    let sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    let cred_id_len = usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
    if cred_id_len == 0 || cred_id_len > 1024 || auth_data.len() <= 55 + cred_id_len {
        return Err(WebAuthnError::MissingAttestedCredentialData);
    }
    let credential_id = auth_data[55..55 + cred_id_len].to_vec();
    let cose_bytes = &auth_data[55 + cred_id_len..];
    let (x, y) = parse_cose_p256(cose_bytes)?;

    Ok(VerifiedRegistration {
        credential_id,
        material: StoredPasskeyMaterial {
            alg: -7,
            x_b64: encode_b64url(&x),
            y_b64: encode_b64url(&y),
            sign_count,
            backup_eligible: (flags & FLAG_BE) != 0,
            backup_state: (flags & FLAG_BS) != 0,
        },
    })
}

/// Verify a WebAuthn Passkey assertion response (`navigator.credentials.get`).
/// Returns the updated `sign_count` on success.
#[allow(clippy::too_many_arguments)]
pub fn verify_assertion(
    expected_rp_id: &str,
    expected_origin: &str,
    expected_challenge: &[u8; 32],
    stored: &StoredPasskeyMaterial,
    client_data_b64: &str,
    authenticator_data_b64: &str,
    signature_b64: &str,
    require_uv: bool,
) -> Result<u32, WebAuthnError> {
    if stored.alg != -7 {
        return Err(WebAuthnError::UnsupportedAlgorithm);
    }
    let client_data_raw = verify_client_data(
        client_data_b64,
        "webauthn.get",
        expected_challenge,
        expected_origin,
    )?;

    let auth_data = decode_b64url(authenticator_data_b64, "authenticatorData")?;
    if auth_data.len() < 37 {
        return Err(WebAuthnError::Cbor(
            "authenticatorData shorter than 37 bytes".to_owned(),
        ));
    }

    let expected_rp_hash = sha256(expected_rp_id.as_bytes());
    if !bool::from(auth_data[0..32].ct_eq(&expected_rp_hash)) {
        return Err(WebAuthnError::RpIdMismatch);
    }

    let flags = auth_data[32];
    if (flags & FLAG_UP) == 0 {
        return Err(WebAuthnError::UserPresenceRequired);
    }
    if require_uv && (flags & FLAG_UV) == 0 {
        return Err(WebAuthnError::UserVerificationRequired);
    }

    let new_sign_count =
        u32::from_be_bytes([auth_data[33], auth_data[34], auth_data[35], auth_data[36]]);
    if (stored.sign_count > 0 || new_sign_count > 0) && new_sign_count <= stored.sign_count {
        return Err(WebAuthnError::SignCountRollback);
    }

    let x_bytes = decode_b64url(&stored.x_b64, "stored.x")?;
    let y_bytes = decode_b64url(&stored.y_b64, "stored.y")?;
    if x_bytes.len() != 32 || y_bytes.len() != 32 {
        return Err(WebAuthnError::InvalidPublicKey);
    }
    let mut x_arr = [0u8; 32];
    let mut y_arr = [0u8; 32];
    x_arr.copy_from_slice(&x_bytes);
    y_arr.copy_from_slice(&y_bytes);
    let point = EncodedPoint::from_affine_coordinates(&x_arr.into(), &y_arr.into(), false);
    let verifying_key =
        VerifyingKey::from_encoded_point(&point).map_err(|_| WebAuthnError::InvalidPublicKey)?;

    let sig_raw = decode_b64url(signature_b64, "signature")?;
    let sig = Signature::from_der(&sig_raw).map_err(|_| WebAuthnError::InvalidSignature)?;

    let client_data_hash = sha256(&client_data_raw);
    let mut signed_payload = Vec::with_capacity(auth_data.len() + 32);
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);

    verifying_key
        .verify(&signed_payload, &sig)
        .map_err(|_| WebAuthnError::InvalidSignature)?;

    Ok(new_sign_count)
}

#[cfg(test)]
pub mod test_helpers {
    use super::*;
    use p256::ecdsa::SigningKey;
    use p256::ecdsa::signature::Signer;
    use rand::rngs::OsRng;

    pub struct SyntheticAuthenticator {
        pub credential_id: Vec<u8>,
        pub signing_key: SigningKey,
        pub sign_count: u32,
    }

    impl SyntheticAuthenticator {
        pub fn new(credential_id: &[u8]) -> Self {
            Self {
                credential_id: credential_id.to_vec(),
                signing_key: SigningKey::random(&mut OsRng),
                sign_count: 1,
            }
        }

        pub fn build_registration(
            &self,
            rp_id: &str,
            origin: &str,
            challenge: &[u8; 32],
        ) -> (String, String) {
            let client_json = serde_json::json!({
                "type": "webauthn.create",
                "challenge": encode_b64url(challenge),
                "origin": origin,
            })
            .to_string();
            let client_b64 = encode_b64url(client_json.as_bytes());

            let verifying_key = self.signing_key.verifying_key();
            let point = verifying_key.to_encoded_point(false);
            let x = point.x().unwrap().as_slice().to_vec();
            let y = point.y().unwrap().as_slice().to_vec();

            let cose_map = CborValue::Map(vec![
                (CborValue::Integer(1.into()), CborValue::Integer(2.into())),
                (
                    CborValue::Integer(3.into()),
                    CborValue::Integer((-7).into()),
                ),
                (
                    CborValue::Integer((-1).into()),
                    CborValue::Integer(1.into()),
                ),
                (CborValue::Integer((-2).into()), CborValue::Bytes(x)),
                (CborValue::Integer((-3).into()), CborValue::Bytes(y)),
            ]);
            let mut cose_bytes = Vec::new();
            ciborium::into_writer(&cose_map, &mut cose_bytes).unwrap();

            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&sha256(rp_id.as_bytes()));
            auth_data.push(FLAG_UP | FLAG_UV | FLAG_AT);
            auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
            auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
            let len_u16 = u16::try_from(self.credential_id.len()).unwrap();
            auth_data.extend_from_slice(&len_u16.to_be_bytes());
            auth_data.extend_from_slice(&self.credential_id);
            auth_data.extend_from_slice(&cose_bytes);

            let att_obj = CborValue::Map(vec![
                (
                    CborValue::Text("fmt".to_owned()),
                    CborValue::Text("none".to_owned()),
                ),
                (
                    CborValue::Text("attStmt".to_owned()),
                    CborValue::Map(vec![]),
                ),
                (
                    CborValue::Text("authData".to_owned()),
                    CborValue::Bytes(auth_data),
                ),
            ]);
            let mut att_bytes = Vec::new();
            ciborium::into_writer(&att_obj, &mut att_bytes).unwrap();

            (client_b64, encode_b64url(&att_bytes))
        }

        pub fn build_assertion(
            &mut self,
            rp_id: &str,
            origin: &str,
            challenge: &[u8; 32],
            with_uv: bool,
        ) -> (String, String, String) {
            self.sign_count += 1;
            let client_json = serde_json::json!({
                "type": "webauthn.get",
                "challenge": encode_b64url(challenge),
                "origin": origin,
            })
            .to_string();
            let client_b64 = encode_b64url(client_json.as_bytes());

            let mut auth_data = Vec::new();
            auth_data.extend_from_slice(&sha256(rp_id.as_bytes()));
            auth_data.push(if with_uv { FLAG_UP | FLAG_UV } else { FLAG_UP });
            auth_data.extend_from_slice(&self.sign_count.to_be_bytes());

            let client_hash = sha256(client_json.as_bytes());
            let mut payload = Vec::with_capacity(auth_data.len() + 32);
            payload.extend_from_slice(&auth_data);
            payload.extend_from_slice(&client_hash);

            let sig: Signature = self.signing_key.sign(&payload);
            let sig_der = sig.to_der();

            (
                client_b64,
                encode_b64url(&auth_data),
                encode_b64url(sig_der.as_bytes()),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::SyntheticAuthenticator;
    use super::*;

    #[test]
    fn verifies_registration_and_assertion_and_rejects_tampering() {
        let mut authn = SyntheticAuthenticator::new(b"synthetic-cred-001");
        let chg1 = [0x11u8; 32];
        let (cd1, att1) = authn.build_registration("localhost", "https://localhost:8443", &chg1);

        let reg =
            verify_registration("localhost", "https://localhost:8443", &chg1, &cd1, &att1).unwrap();
        assert_eq!(reg.credential_id, b"synthetic-cred-001");
        assert_eq!(reg.material.sign_count, 1);

        // Wrong origin rejected.
        assert_eq!(
            verify_registration("localhost", "https://evil.example", &chg1, &cd1, &att1)
                .unwrap_err(),
            WebAuthnError::OriginMismatch
        );

        // Valid assertion advances sign_count.
        let chg2 = [0x22u8; 32];
        let (cd2, ad2, sig2) =
            authn.build_assertion("localhost", "https://localhost:8443", &chg2, true);
        let next_sc = verify_assertion(
            "localhost",
            "https://localhost:8443",
            &chg2,
            &reg.material,
            &cd2,
            &ad2,
            &sig2,
            true,
        )
        .unwrap();
        assert_eq!(next_sc, 2);

        // Replaying same assertion with updated sign_count triggers rollback error.
        let mut updated = reg.material.clone();
        updated.sign_count = next_sc;
        assert_eq!(
            verify_assertion(
                "localhost",
                "https://localhost:8443",
                &chg2,
                &updated,
                &cd2,
                &ad2,
                &sig2,
                true,
            )
            .unwrap_err(),
            WebAuthnError::SignCountRollback
        );

        // Missing UV rejected when require_uv = true.
        let chg3 = [0x33u8; 32];
        let (cd3, ad3, sig3) =
            authn.build_assertion("localhost", "https://localhost:8443", &chg3, false);
        assert_eq!(
            verify_assertion(
                "localhost",
                "https://localhost:8443",
                &chg3,
                &updated,
                &cd3,
                &ad3,
                &sig3,
                true,
            )
            .unwrap_err(),
            WebAuthnError::UserVerificationRequired
        );
    }
}
