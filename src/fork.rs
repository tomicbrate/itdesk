//! ITDESK fork policy. Everything that makes this build different from upstream RustDesk is
//! decided here, so the rest of the tree only asks this module (and `fork_net`, its
//! network/IPC half):
//!
//! 1. **Relay-only.** No session is ever carried peer to peer: no TCP/UDP/IPv6 hole punching,
//!    no WebRTC, no same-LAN shortcut, no direct IP access, no LAN discovery. Every session
//!    goes client -> relay server (hbbr) -> client.
//! 2. **Its own server, never the public ones.** The server address and its public key are
//!    asked for on first start (or come from the build, see below). Until they are set the
//!    app is offline: it has no fallback to the public RustDesk servers.
//! 3. **Server access password.** A server can require an access password on top of its key.
//!    It is asked for together with the address and the key, and never sent as such: each
//!    request carries a token derived from it and from what the request is for.
//! 4. **No device passwords.** A device is reached through its "Allow connections from" list:
//!    switched on, the IDs in the list connect without any password or prompt; switched off,
//!    nobody connects. Because a password no longer stands between a caller and the device,
//!    the caller's ID is not taken on its word: it has to be proven with the key the server
//!    has on record for that ID (see "Proof of identity" below).

use base::config::keys;
use hbb_common::{
    config,
    sodiumoxide::crypto::{hash::sha256, sign},
};

/// Compile-time switch. `false` is not a supported configuration of this fork; the constant
/// exists so every gate in the tree can be found by searching for it.
pub const RELAY_ONLY: bool = true;

/// Name of the application: window titles, tray, install directory, service name, config
/// directory. (Icons and the executable file name are build assets, not decided here.)
pub const APP_NAME: &str = "ITDESK";

// ---------------------------------------------------------------------------------------------
// Server. By default nothing is compiled in: the first-start dialog asks for the server
// address and its public key. A build can ship them prefilled instead, by writing them into
// the second argument of each `pick` below or by setting the environment variable of the
// same name when building (a variable that is set and not empty wins over the literal).
// Prefilled values are defaults, not locks: the dialog shows them and they can be changed.
//
//   FORK_ID_SERVER      host or host:port of hbbs, e.g. "rd.example.com"          (optional)
//   FORK_SERVER_KEY     contents of id_ed25519.pub on the server                  (optional)
//   FORK_TRUSTED_IDS    comma separated IDs that are in the "Allow connections
//                       from" list of every install until the list is edited on
//                       the device, e.g. your technicians' IDs.                   (optional)
// ---------------------------------------------------------------------------------------------
pub const ID_SERVER: &str = pick(option_env!("FORK_ID_SERVER"), "");
pub const SERVER_KEY: &str = pick(option_env!("FORK_SERVER_KEY"), "");
pub const TRUSTED_IDS: &str = pick(option_env!("FORK_TRUSTED_IDS"), "");

const fn pick(env: Option<&'static str>, literal: &'static str) -> &'static str {
    match env {
        // CI passes an unset repository variable as an empty string; treat it as unset.
        Some(v) if !v.is_empty() => v,
        _ => literal,
    }
}

/// What the server address reads as until one has been entered. Upstream falls back to the
/// public RustDesk servers whenever the address option is empty; with this as the option's
/// default it is never empty, and a name under `.invalid` is guaranteed never to resolve
/// (RFC 2606), so an app that has not been set up talks to nobody.
pub const UNCONFIGURED_SERVER: &str = "unconfigured.invalid";

/// Whether `server` (an address option value, with or without a port) is a real server.
pub fn server_is_configured(server: &str) -> bool {
    !server.is_empty() && !server.starts_with(UNCONFIGURED_SERVER)
}

pub const MSG_SERVER_NOT_SET: &str = "The server is not set up yet";

/// Message shown when something asks for a connection that would not go through the server.
pub const DIRECT_REFUSED: &str = "This build only connects through its own server";

/// Pins the settings this fork does not let anyone change and sets its defaults.
/// Idempotent; called from `load_custom_client()`, which every process (UI, service, server,
/// connection manager) runs before it reads a single option.
pub fn apply() {
    // First: the config directory is named after the application.
    *config::APP_NAME.write().unwrap() = APP_NAME.to_owned();
    {
        let mut o = config::OVERWRITE_SETTINGS.write().unwrap();
        let mut pin = |k: &str, v: &str| {
            o.insert(k.to_owned(), v.to_owned());
        };
        // No way around the relay.
        pin(keys::OPTION_DIRECT_SERVER, "N");
        pin(keys::OPTION_DIRECT_ACCESS_PORT, "");
        pin(keys::OPTION_ENABLE_LAN_DISCOVERY, "N");
        pin(keys::OPTION_ICE_SERVERS, "");
        // Never replace this build with an upstream RustDesk release.
        pin(keys::OPTION_ALLOW_AUTO_UPDATE, "N");
        // Device passwords and click-to-accept do not exist in this build. Pinned so values
        // left behind by an upstream install cannot bring any of it back.
        pin(keys::OPTION_APPROVE_MODE, "click");
        pin("allow-hide-cm", "N");
    }
    {
        let mut o = config::OVERWRITE_LOCAL_SETTINGS.write().unwrap();
        for k in [
            keys::OPTION_ENABLE_TCP_PUNCH,
            keys::OPTION_ENABLE_UDP_PUNCH,
            keys::OPTION_ENABLE_IPV6_PUNCH,
            keys::OPTION_ENABLE_WEBRTC,
            keys::OPTION_ENABLE_CHECK_UPDATE,
        ] {
            o.insert(k.to_owned(), "N".to_owned());
        }
    }
    {
        // Defaults, not pins: they are what an option reads as until it is set on the
        // device, and what it falls back to when it is cleared there.
        let mut o = config::DEFAULT_SETTINGS.write().unwrap();
        let mut default = |k: &str, v: &str| {
            o.entry(k.to_owned()).or_insert_with(|| v.to_owned());
        };
        // Never empty, see `UNCONFIGURED_SERVER`.
        default(
            keys::OPTION_CUSTOM_RENDEZVOUS_SERVER,
            if ID_SERVER.is_empty() {
                UNCONFIGURED_SERVER
            } else {
                ID_SERVER
            },
        );
        if !SERVER_KEY.is_empty() {
            default(keys::OPTION_KEY, SERVER_KEY);
        }
        if !TRUSTED_IDS.is_empty() {
            default(keys::OPTION_ALLOWED_IDS, TRUSTED_IDS);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// "Allow connections from"
// ---------------------------------------------------------------------------------------------

pub const MSG_NOT_ACCEPTING: &str = "This device does not accept connections";
pub const MSG_ID_NOT_ALLOWED: &str = "Your ID is not allowed to connect to this device";
pub const MSG_ID_NOT_PROVEN: &str = "Your ID could not be verified";

/// The switch is on only for the stored value "Y". Unset is off.
#[inline]
pub fn switch_is_on(v: &str) -> bool {
    v == "Y"
}

/// IDs in the "Allow connections from" list, as stored in `allowed-ids`.
pub fn parse_ids(list: &str) -> Vec<String> {
    list.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(|x| x.trim().to_owned())
        .filter(|x| !x.is_empty())
        .collect()
}

/// Exact match only, no wildcards: this list grants access without a password, so a pattern
/// that matches more than its author meant must not be possible.
pub fn ids_contain(list: &str, id: &str) -> bool {
    // A controller on another server reports itself as `id@server`. This build has one
    // server, so such an id is never in the list.
    if id.is_empty() || id.contains('@') {
        return false;
    }
    parse_ids(list).iter().any(|x| x == id)
}

/// First half of the decision for an incoming login: is `claimed_id` let in at all?
/// The second half, whether the caller really is `claimed_id`, is `verify_login_proof`.
pub fn incoming_allowed(switch: &str, list: &str, claimed_id: &str) -> Result<(), &'static str> {
    if !switch_is_on(switch) {
        return Err(MSG_NOT_ACCEPTING);
    }
    if !ids_contain(list, claimed_id) {
        return Err(MSG_ID_NOT_ALLOWED);
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Server access password
//
// The password itself never leaves the first-start dialog. What is stored on the device is
// `access_secret(password)`, and what goes to the server with a request is
// `<server key>:<access_token(secret, context)>` in the request's existing `licence_key`
// field, where the context names what the request is for. A token seen on the wire is
// therefore only good for that one target or relay session, and does not give away the
// password to anyone who cannot guess it.
// ---------------------------------------------------------------------------------------------

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    s
}

/// What a device stores instead of the password. Must match `access_secret` on the server.
pub fn access_secret(password: &str) -> String {
    let mut data = b"ITDESK access v1\0".to_vec();
    data.extend_from_slice(password.as_bytes());
    hex(&sha256::hash(&data).0)
}

/// Must match `access_token` on the server.
pub fn access_token(secret: &str, context: &str) -> String {
    let mut data = secret.as_bytes().to_vec();
    data.push(0);
    data.extend_from_slice(context.as_bytes());
    hex(&sha256::hash(&data).0)
}

/// Context of a request to hbbs about the device `target_id`.
pub fn punch_context(target_id: &str) -> String {
    format!("punch:{target_id}")
}

/// Context of a request that names the relay session `uuid`, to hbbs or to hbbr.
pub fn relay_context(uuid: &str) -> String {
    format!("relay:{uuid}")
}

/// The value of a request's `licence_key` field. Without a stored secret it is the bare
/// server key, which a server with an access password refuses.
pub fn licence_key(key: &str, secret: &str, context: &str) -> String {
    if secret.is_empty() {
        key.to_owned()
    } else {
        format!("{key}:{}", access_token(secret, context))
    }
}

/// `token` value of the `PunchHoleRequest` that asks hbbs for the signed public key of an ID
/// instead of a connection to it. Must match the server.
pub const ID_CERT_REQUEST: &str = "itdesk:id-cert:v1";

// ---------------------------------------------------------------------------------------------
// Proof of identity
//
// The ID in a login request is only what the caller says about itself. Every device has a
// signing key pair, and hbbs has the public half on record for the device's ID and hands it
// out signed with the server key (the "certificate"; it is how a caller already checks that
// it reached the right device). A login therefore carries, in the field that used to carry
// the password hash:
//
//     [1][len(cert) as u16 BE][cert][signature by the caller's key over the statement]
//
// and the statement names the challenge the called device chose for this connection, the
// called device, and the caller. The called device accepts the claimed ID only if the
// certificate is signed by the key of the server the device is set up with, is for the
// claimed ID, and its key signed exactly this statement.
//
// The statement names the called device so that a device the caller connects to cannot pass
// the proof on to a third one. The challenge is short (it is upstream's six-character one);
// that is acceptable because a proof never leaves the encrypted session it was made for and
// is useless against any other device.
// ---------------------------------------------------------------------------------------------

const PROOF_VERSION: u8 = 1;
const STATEMENT_PREFIX: &[u8] = b"ITDESK login v1\0";

fn push_field(out: &mut Vec<u8>, field: &str) {
    // Length-prefixed, so no choice of ids can make two different triples read the same.
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field.as_bytes());
}

fn login_statement(challenge: &str, controlled_id: &str, controller_id: &str) -> Vec<u8> {
    let mut out = STATEMENT_PREFIX.to_vec();
    push_field(&mut out, challenge);
    push_field(&mut out, controlled_id);
    push_field(&mut out, controller_id);
    out
}

/// Built by the controlling side. `cert` is what hbbs returned for `controller_id`, `sk` is
/// this device's signing key. `None` when the inputs cannot make a valid proof.
pub fn make_login_proof(
    cert: &[u8],
    sk: &[u8],
    challenge: &str,
    controlled_id: &str,
    controller_id: &str,
) -> Option<Vec<u8>> {
    if cert.is_empty() || cert.len() > u16::MAX as usize || challenge.is_empty() {
        return None;
    }
    if sk.len() != sign::SECRETKEYBYTES {
        return None;
    }
    let mut sk_ = [0u8; sign::SECRETKEYBYTES];
    sk_.copy_from_slice(sk);
    let signed = sign::sign(
        &login_statement(challenge, controlled_id, controller_id),
        &sign::SecretKey(sk_),
    );
    let mut out = Vec::with_capacity(3 + cert.len() + signed.len());
    out.push(PROOF_VERSION);
    out.extend_from_slice(&(cert.len() as u16).to_be_bytes());
    out.extend_from_slice(cert);
    out.extend_from_slice(&signed);
    Some(out)
}

/// Checked by the controlled side. `decode_cert` verifies a certificate against the server
/// key and returns the `(id, public key)` it vouches for. Every failure is a refusal.
pub fn verify_login_proof(
    proof: &[u8],
    challenge: &str,
    controlled_id: &str,
    claimed_controller_id: &str,
    decode_cert: impl Fn(&[u8]) -> Option<(String, [u8; 32])>,
) -> bool {
    if challenge.is_empty() || controlled_id.is_empty() || claimed_controller_id.is_empty() {
        return false;
    }
    if proof.len() < 3 || proof[0] != PROOF_VERSION {
        return false;
    }
    let cert_len = u16::from_be_bytes([proof[1], proof[2]]) as usize;
    if cert_len == 0 || proof.len() < 3 + cert_len {
        return false;
    }
    let (cert, signed) = proof[3..].split_at(cert_len);
    let Some((id, pk)) = decode_cert(cert) else {
        return false;
    };
    if id != claimed_controller_id {
        return false;
    }
    let Ok(statement) = sign::verify(signed, &sign::PublicKey(pk)) else {
        return false;
    };
    statement == login_statement(challenge, controlled_id, claimed_controller_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_means_nobody() {
        for switch in ["", "N", "y", "1"] {
            assert_eq!(
                incoming_allowed(switch, "123456789", "123456789"),
                Err(MSG_NOT_ACCEPTING),
                "{switch:?}"
            );
        }
    }

    #[test]
    fn on_means_exactly_the_listed_ids() {
        let list = "123456789, 987654321;555 000111222\n42";
        for id in ["123456789", "987654321", "555", "000111222", "42"] {
            assert_eq!(incoming_allowed("Y", list, id), Ok(()), "{id}");
        }
        for id in [
            "12345678",
            "1234567890",
            "",
            "*",
            "123456789@other.example.com",
        ] {
            assert_eq!(
                incoming_allowed("Y", list, id),
                Err(MSG_ID_NOT_ALLOWED),
                "{id:?}"
            );
        }
    }

    #[test]
    fn on_with_an_empty_list_means_nobody() {
        assert_eq!(
            incoming_allowed("Y", "", "123456789"),
            Err(MSG_ID_NOT_ALLOWED)
        );
        assert_eq!(
            incoming_allowed("Y", " , ;", "123456789"),
            Err(MSG_ID_NOT_ALLOWED)
        );
    }

    #[test]
    fn no_wildcards() {
        assert_eq!(
            incoming_allowed("Y", "*", "123456789"),
            Err(MSG_ID_NOT_ALLOWED)
        );
        assert_eq!(
            incoming_allowed("Y", "1234*", "123456789"),
            Err(MSG_ID_NOT_ALLOWED)
        );
    }

    // The same vectors are asserted in the server's tests (src/common.rs): client and server
    // must derive identical values or no request is ever accepted.
    #[test]
    fn access_token_vectors() {
        let secret = access_secret("Example-Password 1");
        assert_eq!(
            secret,
            "8d994355e48c1f12cf45003e3110e48190cb389c561c28ca069c1e0a20bd0792"
        );
        assert_eq!(
            access_token(&secret, &punch_context("123456789")),
            "899cc2f3e4ba3b562f43d539827700dcaa376a14cf8d14d542acc6a33880b17e"
        );
        assert_eq!(
            access_token(
                &secret,
                &relay_context("7f0c1c2e-5b1a-4a3f-9d2e-0123456789ab")
            ),
            "4de83019685d815761ea5992210a8dab002adc5d058a85531dd0d04871bfe0c7"
        );
    }

    #[test]
    fn licence_key_carries_a_token_only_with_a_secret() {
        assert_eq!(licence_key("KEY=", "", "punch:1"), "KEY=");
        let with = licence_key("KEY=", "abc", "punch:1");
        assert_eq!(with, format!("KEY=:{}", access_token("abc", "punch:1")));
        assert_ne!(with, licence_key("KEY=", "abc", "punch:2"));
    }

    #[test]
    fn statement_fields_cannot_run_into_each_other() {
        assert_ne!(
            login_statement("ab", "c", "d"),
            login_statement("a", "bc", "d")
        );
        assert_ne!(
            login_statement("a", "bc", "d"),
            login_statement("a", "b", "cd")
        );
    }
}
