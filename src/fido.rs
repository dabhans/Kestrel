//! FIDO2 security keys (YubiKey, SoloKey, Feitian, ...) for the vault.
//!
//! Kestrel does not talk to the hardware itself: on Windows it goes through the
//! system WebAuthn API (`webauthn.dll`), which shows the standard Windows Security
//! dialog, handles USB/NFC/BLE transports and the key's PIN. The vault uses the
//! FIDO2 `hmac-secret` extension: the key computes an HMAC over a salt with a secret
//! that never leaves the key, and that 32-byte output is used as a wrapping key.
//!
//! All calls block until the user touches the key or cancels, so run them on a
//! worker thread (see `spawn`).

use std::sync::mpsc;
use zeroize::Zeroizing;

/// Relying party id for Kestrel's credentials. Native apps may use any id with the
/// Windows API; this keeps Kestrel's credentials apart from any website's.
#[allow(dead_code)]
const RP_ID: &str = "kestrel.vault";

/// A security key registered for the vault.
pub struct Registered {
    pub credential_id: Vec<u8>,
    pub secret: Zeroizing<[u8; 32]>,
}

/// The answer from an unlock: which key answered and its hmac-secret output.
pub struct Answer {
    pub credential_id: Vec<u8>,
    pub secret: Zeroizing<[u8; 32]>,
}

/// Is the platform able to use security keys for the vault?
pub fn available() -> Result<(), String> {
    imp::available()
}

/// Register a new key (two touches: create the credential, then read its secret).
/// `exclude` lists credential ids already registered, so the same key is refused.
pub fn register(hwnd: isize, salt: [u8; 32], exclude: Vec<Vec<u8>>) -> Result<Registered, String> {
    imp::register(hwnd, salt, exclude)
}

/// Ask any of the registered keys for its hmac-secret output (one touch).
pub fn unlock(hwnd: isize, salt: [u8; 32], allow: Vec<Vec<u8>>) -> Result<Answer, String> {
    imp::unlock(hwnd, salt, allow)
}

/// Run a blocking security key call on a worker thread.
pub fn spawn<T: Send + 'static>(ctx: egui::Context, f: impl FnOnce() -> Result<T, String> + Send + 'static) -> mpsc::Receiver<Result<T, String>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
        ctx.request_repaint();
    });
    rx
}

/// The window the Windows Security dialog should be attached to.
pub fn foreground_window() -> isize {
    imp::foreground_window()
}

#[cfg(windows)]
mod imp {
    use super::{Answer, RP_ID, Registered};
    use windows_sys::Win32::Foundation::{HWND, NTE_USER_CANCELLED};
    use windows_sys::Win32::Networking::WindowsWebServices::*;
    use windows_sys::core::{BOOL, HRESULT};

    /// hmac-secret in GetAssertion needs API version 4 (Windows 11 22H2 and later).
    const MIN_API: u32 = WEBAUTHN_API_VERSION_4;
    const TIMEOUT_MS: u32 = 60_000;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn random<const N: usize>() -> [u8; N] {
        let mut b = [0u8; N];
        getrandom::fill(&mut b).expect("OS random number generator unavailable");
        b
    }

    fn error(hr: HRESULT, what: &str) -> String {
        if hr == NTE_USER_CANCELLED {
            return "Cancelled".into();
        }
        // SAFETY: WebAuthNGetErrorName returns a static, NUL-terminated string.
        let name = unsafe {
            let p = WebAuthNGetErrorName(hr);
            if p.is_null() {
                String::new()
            } else {
                let mut n = 0;
                while *p.add(n) != 0 {
                    n += 1;
                }
                String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
            }
        };
        match name.as_str() {
            "NotAllowedError" => "Cancelled, timed out, or the key was not recognised".into(),
            "InvalidStateError" => "This security key is already registered".into(),
            "NotSupportedError" => "This security key does not support the hmac-secret extension".into(),
            "" => format!("{what} failed (0x{:08X})", hr as u32),
            n => format!("{what} failed: {n} (0x{:08X})", hr as u32),
        }
    }

    pub fn available() -> Result<(), String> {
        // SAFETY: plain FFI call without arguments.
        let v = unsafe { WebAuthNGetApiVersionNumber() };
        if v < MIN_API {
            return Err("Security keys need Windows 11 version 22H2 or newer".into());
        }
        Ok(())
    }

    pub fn foreground_window() -> isize {
        // SAFETY: plain FFI call without arguments.
        unsafe { windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow() as isize }
    }

    /// clientDataJSON for a native caller. Nothing checks it (Kestrel does not
    /// verify signatures; it only uses the hmac-secret output), but it must be valid.
    fn client_data(kind: &str) -> Vec<u8> {
        let challenge: String = random::<32>().iter().map(|b| format!("{b:02x}")).collect();
        format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://{RP_ID}","crossOrigin":false}}"#).into_bytes()
    }

    fn cred_list(ids: &mut [Vec<u8>], ty: *const u16) -> Vec<WEBAUTHN_CREDENTIAL> {
        ids.iter_mut()
            .map(|id| WEBAUTHN_CREDENTIAL {
                dwVersion: WEBAUTHN_CREDENTIAL_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: id.as_mut_ptr(),
                pwszCredentialType: ty,
            })
            .collect()
    }

    pub fn register(hwnd: isize, salt: [u8; 32], mut exclude: Vec<Vec<u8>>) -> Result<Registered, String> {
        available()?;
        let rp_id = wide(RP_ID);
        let rp_name = wide("Kestrel");
        let user_name = wide("Kestrel vault");
        let mut user_id = random::<16>().to_vec();
        let mut data = client_data("webauthn.create");
        let hash_alg = WEBAUTHN_HASH_ALGORITHM_SHA_256;

        let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
            pwszId: rp_id.as_ptr(),
            pwszName: rp_name.as_ptr(),
            pwszIcon: std::ptr::null(),
        };
        let user = WEBAUTHN_USER_ENTITY_INFORMATION {
            dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
            cbId: user_id.len() as u32,
            pbId: user_id.as_mut_ptr(),
            pwszName: user_name.as_ptr(),
            pwszIcon: std::ptr::null(),
            pwszDisplayName: user_name.as_ptr(),
        };
        let mut params = [
            WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
            },
            WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
                dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
                pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
                lAlg: -8, // EdDSA
            },
        ];
        let cose = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: params.len() as u32, pCredentialParameters: params.as_mut_ptr() };
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: data.len() as u32,
            pbClientDataJSON: data.as_mut_ptr(),
            pwszHashAlgId: hash_alg,
        };
        let mut hmac_on: BOOL = 1;
        let mut ext = [WEBAUTHN_EXTENSION {
            pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
            cbExtension: std::mem::size_of::<BOOL>() as u32,
            pvExtension: (&mut hmac_on as *mut BOOL).cast(),
        }];
        let mut excl = cred_list(&mut exclude, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY);
        let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS_VERSION_4,
            dwTimeoutMilliseconds: TIMEOUT_MS,
            CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: excl.len() as u32, pCredentials: excl.as_mut_ptr() },
            Extensions: WEBAUTHN_EXTENSIONS { cExtensions: 1, pExtensions: ext.as_mut_ptr() },
            // Hardware keys only, not Windows Hello on this PC.
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            bRequireResidentKey: 0,
            // Always with the key's PIN: the hmac-secret output differs with and
            // without user verification, so it must be the same every time.
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            ..Default::default()
        };

        let mut att: *mut WEBAUTHN_CREDENTIAL_ATTESTATION = std::ptr::null_mut();
        // SAFETY: every pointer refers to a local that outlives the call; the result is
        // freed with WebAuthNFreeCredentialAttestation below.
        let hr = unsafe { WebAuthNAuthenticatorMakeCredential(hwnd as HWND, &rp, &user, &cose, &client, &options, &mut att) };
        if hr != 0 || att.is_null() {
            return Err(error(hr, "Registering the security key"));
        }
        // SAFETY: att is a valid attestation returned by the API.
        let credential_id = unsafe {
            let a = &*att;
            let id = std::slice::from_raw_parts(a.pbCredentialId, a.cbCredentialId as usize).to_vec();
            WebAuthNFreeCredentialAttestation(att);
            id
        };
        if credential_id.is_empty() {
            return Err("The security key returned no credential".into());
        }
        // Second touch: read the key's secret for the vault salt.
        let answer = unlock(hwnd, salt, vec![credential_id.clone()])?;
        Ok(Registered { credential_id, secret: answer.secret })
    }

    pub fn unlock(hwnd: isize, salt: [u8; 32], mut allow: Vec<Vec<u8>>) -> Result<Answer, String> {
        available()?;
        if allow.is_empty() {
            return Err("No security keys are registered".into());
        }
        let rp_id = wide(RP_ID);
        let mut data = client_data("webauthn.get");
        let client = WEBAUTHN_CLIENT_DATA {
            dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
            cbClientDataJSON: data.len() as u32,
            pbClientDataJSON: data.as_mut_ptr(),
            pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
        };
        let mut creds = cred_list(&mut allow, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY);
        let mut salt_buf = salt;
        let mut global = WEBAUTHN_HMAC_SECRET_SALT { cbFirst: 32, pbFirst: salt_buf.as_mut_ptr(), cbSecond: 0, pbSecond: std::ptr::null_mut() };
        let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES { pGlobalHmacSalt: &mut global, cCredWithHmacSecretSaltList: 0, pCredWithHmacSecretSaltList: std::ptr::null_mut() };
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_VERSION_6,
            dwTimeoutMilliseconds: TIMEOUT_MS,
            CredentialList: WEBAUTHN_CREDENTIALS { cCredentials: creds.len() as u32, pCredentials: creds.as_mut_ptr() },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            pHmacSecretSaltValues: &mut salts,
            ..Default::default()
        };
        let mut assertion: *mut WEBAUTHN_ASSERTION = std::ptr::null_mut();
        // SAFETY: as in register; the result is freed with WebAuthNFreeAssertion.
        let hr = unsafe { WebAuthNAuthenticatorGetAssertion(hwnd as HWND, rp_id.as_ptr(), &client, &options, &mut assertion) };
        if hr != 0 || assertion.is_null() {
            return Err(error(hr, "Reading the security key"));
        }
        // SAFETY: assertion is valid until freed; pHmacSecret is checked for null.
        let out = unsafe {
            let a = &*assertion;
            let id = std::slice::from_raw_parts(a.Credential.pbId, a.Credential.cbId as usize).to_vec();
            let secret = if a.dwVersion >= WEBAUTHN_ASSERTION_VERSION_3 && !a.pHmacSecret.is_null() {
                let s = &*a.pHmacSecret;
                if s.cbFirst == 32 && !s.pbFirst.is_null() {
                    let mut b = zeroize::Zeroizing::new([0u8; 32]);
                    b.copy_from_slice(std::slice::from_raw_parts(s.pbFirst, 32));
                    Some(b)
                } else {
                    None
                }
            } else {
                None
            };
            WebAuthNFreeAssertion(assertion);
            (id, secret)
        };
        match out {
            (id, Some(secret)) => Ok(Answer { credential_id: id, secret }),
            _ => Err("The security key did not return an hmac-secret. Use a FIDO2 key (YubiKey 5 or newer).".into()),
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Answer, Registered};
    const MSG: &str = "Security keys are currently supported on Windows only";
    pub fn available() -> Result<(), String> {
        Err(MSG.into())
    }
    pub fn foreground_window() -> isize {
        0
    }
    pub fn register(_: isize, _: [u8; 32], _: Vec<Vec<u8>>) -> Result<Registered, String> {
        Err(MSG.into())
    }
    pub fn unlock(_: isize, _: [u8; 32], _: Vec<Vec<u8>>) -> Result<Answer, String> {
        Err(MSG.into())
    }
}
