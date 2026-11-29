//! Saved Apple ID passwords, unlocked with Touch ID.
//!
//! On macOS the password lives in the login Keychain (service
//! [`SERVICE`], account = Apple ID email). Reading it back is gated by a
//! LocalAuthentication prompt (Touch ID, or the Mac password as a fallback),
//! so a saved password is never filled in without the owner present.
//! Other platforms have no saved passwords; every call is a no-op.

#[cfg(target_os = "macos")]
pub const SERVICE: &str = "dev.khcrysalis.PlumeImpactor.appleid";

#[cfg(target_os = "macos")]
mod imp {
    use super::SERVICE;
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit};
    use security_framework::passwords::{
        delete_generic_password, get_generic_password, set_generic_password,
    };

    /// Emails that have a saved password, without reading any password.
    pub fn saved_emails() -> Vec<String> {
        let results = ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .service(SERVICE)
            .load_attributes(true)
            .limit(Limit::All)
            .search();
        let mut emails: Vec<String> = match results {
            Ok(results) => results
                .iter()
                .filter_map(|r| r.simplify_dict())
                .filter_map(|d| d.get("acct").cloned())
                .filter(|e| !e.is_empty())
                .collect(),
            Err(_) => Vec::new(),
        };
        emails.sort();
        emails.dedup();
        emails
    }

    pub fn has_saved(email: &str) -> bool {
        let email = email.trim().to_lowercase();
        !email.is_empty() && saved_emails().iter().any(|e| *e == email)
    }

    pub fn save(email: &str, password: &str) -> Result<(), String> {
        let email = email.trim().to_lowercase();
        set_generic_password(SERVICE, &email, password.as_bytes())
            .map_err(|e| format!("Could not save the password to Keychain: {e}"))
    }

    pub fn delete(email: &str) {
        let _ = delete_generic_password(SERVICE, &email.trim().to_lowercase());
    }

    /// Asks for Touch ID (or the Mac password), then returns the saved password.
    /// Blocks until the prompt is answered; call it off the UI thread.
    pub fn load_with_touch_id(email: &str) -> Result<String, String> {
        authenticate("sign in to your Apple ID")?;
        let bytes = get_generic_password(SERVICE, &email.trim().to_lowercase())
            .map_err(|e| format!("No saved password for this Apple ID ({e})"))?;
        String::from_utf8(bytes).map_err(|_| "The saved password is not valid text".to_string())
    }

    fn authenticate(reason: &str) -> Result<(), String> {
        use block2::RcBlock;
        use objc2::runtime::Bool;
        use objc2_foundation::{NSError, NSString};
        use objc2_local_authentication::{LAContext, LAPolicy};
        use std::sync::mpsc;

        // Touch ID when available; the Mac's login password otherwise.
        let policy = LAPolicy::DeviceOwnerAuthentication;
        let context = unsafe { LAContext::new() };
        if let Err(e) = unsafe { context.canEvaluatePolicy_error(policy) } {
            return Err(format!(
                "Touch ID is not available: {}",
                e.localizedDescription()
            ));
        }

        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
            let result = if success.as_bool() {
                Ok(())
            } else if let Some(error) = unsafe { error.as_ref() } {
                Err(error.localizedDescription().to_string())
            } else {
                Err("Authentication failed".to_string())
            };
            let _ = tx.send(result);
        });
        let reason = NSString::from_str(reason);
        unsafe { context.evaluatePolicy_localizedReason_reply(policy, &reason, &reply) };

        // `context` stays alive until the reply arrives, as LocalAuthentication requires.
        let result = rx
            .recv()
            .unwrap_or_else(|_| Err("Authentication was interrupted".to_string()));
        drop(context);
        result
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub fn saved_emails() -> Vec<String> {
        Vec::new()
    }
    pub fn has_saved(_email: &str) -> bool {
        false
    }
    pub fn save(_email: &str, _password: &str) -> Result<(), String> {
        Ok(())
    }
    pub fn delete(_email: &str) {}
    pub fn load_with_touch_id(_email: &str) -> Result<String, String> {
        Err("Saved passwords are only available on macOS".to_string())
    }
}

pub use imp::{delete, has_saved, load_with_touch_id, save, saved_emails};
