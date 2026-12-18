//! Network, IPC and UI glue for the fork policy. The rules themselves, and the reasons for
//! them, are in `fork.rs`; this file only fetches what those rules need (the stored access
//! secret, this device's signing key, its certificate from hbbs) and applies them.

use crate::fork;
use base::config::keys;
use hbb_common::{
    anyhow::anyhow,
    bail,
    config::{Config, CONNECT_TIMEOUT, READ_TIMEOUT, RENDEZVOUS_PORT},
    log,
    rendezvous_proto::*,
    socket_client::connect_tcp,
    tokio, ResultType,
};
use std::sync::Mutex;

const ERR_WRONG_PASSWORD: &str = "The server key or password on this device is wrong";
const ERR_NOT_REGISTERED: &str = "This device is not registered with the server yet";

// ---------------------------------------------------------------------------------------------
// Server access password
// ---------------------------------------------------------------------------------------------

/// An option as the server process has it. That process reads its own config; every other
/// process asks it, the same way `get_key` does.
async fn option(key: &str) -> String {
    #[cfg(not(target_os = "ios"))]
    if !crate::is_server() {
        let mut options = crate::ipc::get_options_async().await;
        return options.remove(key).unwrap_or_default();
    }
    Config::get_option(key)
}

/// The stored access secret (never the password, see `fork::access_secret`). Empty when the
/// server has no access password.
pub async fn access_secret() -> String {
    option(keys::OPTION_SERVER_ACCESS).await
}

/// Value for the `licence_key` field of a request to hbbs or hbbr.
pub async fn licence_key(key: &str, context: &str) -> String {
    fork::licence_key(key, &access_secret().await, context)
}

// ---------------------------------------------------------------------------------------------
// Proof of identity, controlling side
// ---------------------------------------------------------------------------------------------

/// This device's signing key pair as `(secret, public)`. The pair hbbs has on record is the
/// one of the process that registers the device, so that process is asked first.
async fn device_key_pair() -> (Vec<u8>, Vec<u8>) {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if !crate::is_server() {
        match confirmed_key_pair(1_000).await {
            Ok(Some(pair)) => return pair,
            Ok(None) => log::debug!("the server process has no confirmed key yet"),
            Err(err) => log::debug!("could not ask the server process for its key: {err}"),
        }
    }
    Config::get_key_pair()
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
async fn confirmed_key_pair(ms_timeout: u64) -> ResultType<Option<(Vec<u8>, Vec<u8>)>> {
    let mut c = crate::ipc::connect(ms_timeout, "").await?;
    c.send(&crate::ipc::Data::ConfirmedKey(None)).await?;
    match c.next_timeout(ms_timeout).await? {
        Some(crate::ipc::Data::ConfirmedKey(pair)) => Ok(pair),
        _ => Ok(None),
    }
}

/// Asks the hbbs at `server` for the public key it has on record for `id`, signed with the
/// server key. The request passes the same access check as a connection request to `id`.
async fn request_id_cert(server: &str, key: &str, secret: &str, id: &str) -> ResultType<Vec<u8>> {
    let mut socket = connect_tcp(server, CONNECT_TIMEOUT).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_punch_hole_request(PunchHoleRequest {
        id: id.to_owned(),
        token: fork::ID_CERT_REQUEST.to_owned(),
        licence_key: fork::licence_key(key, secret, &fork::punch_context(id)),
        version: crate::VERSION.to_owned(),
        ..Default::default()
    });
    socket.send(&msg_out).await?;
    let Some(msg_in) = crate::get_next_nonkeyexchange_msg(&mut socket, Some(READ_TIMEOUT)).await
    else {
        bail!("The server did not answer");
    };
    match msg_in.union {
        Some(rendezvous_message::Union::PunchHoleResponse(ph)) => {
            if !ph.pk.is_empty() {
                return Ok(ph.pk.to_vec());
            }
            match ph.failure.enum_value() {
                Ok(punch_hole_response::Failure::LICENSE_MISMATCH) => bail!(ERR_WRONG_PASSWORD),
                _ => bail!(ERR_NOT_REGISTERED),
            }
        }
        _ => bail!("Unexpected answer from the server"),
    }
}

// (id, public key) the cached certificate was issued for, and the certificate.
static ID_CERT: Mutex<Option<(String, Vec<u8>, Vec<u8>)>> = Mutex::new(None);

async fn id_cert(id: &str, pk: &[u8]) -> ResultType<Vec<u8>> {
    if let Some((cached_id, cached_pk, cert)) = ID_CERT.lock().unwrap().as_ref() {
        if cached_id == id && cached_pk == pk {
            return Ok(cert.clone());
        }
    }
    let (server, _, _) = crate::get_rendezvous_server(1_000).await;
    if !fork::server_is_configured(&server) {
        bail!(fork::MSG_SERVER_NOT_SET);
    }
    let cert = request_id_cert(
        &server,
        &option(keys::OPTION_KEY).await,
        &access_secret().await,
        id,
    )
    .await?;
    *ID_CERT.lock().unwrap() = Some((id.to_owned(), pk.to_vec(), cert.clone()));
    Ok(cert)
}

/// What a login to `controlled_id` carries in place of a password, answering the challenge
/// that device sent for this connection. The ID proven is the one the login request names
/// as `my_id`.
pub async fn login_proof(challenge: &str, controlled_id: &str) -> ResultType<Vec<u8>> {
    let my_id = Config::get_id();
    let (sk, pk) = device_key_pair().await;
    let cert = id_cert(&my_id, &pk).await?;
    fork::make_login_proof(&cert, &sk, challenge, controlled_id, &my_id)
        .ok_or_else(|| anyhow!("This device could not sign its login"))
}

// ---------------------------------------------------------------------------------------------
// Controlled side
// ---------------------------------------------------------------------------------------------

/// The whole decision for an incoming login: the switch is on, the claimed ID is in the
/// list, and the caller proved it is that ID to the key of the server this device is set up
/// with. `Err` carries the message for the caller.
pub fn authorize_login(
    claimed_id: &str,
    proof: &[u8],
    challenge: &str,
) -> Result<(), &'static str> {
    fork::incoming_allowed(
        &Config::get_option(keys::OPTION_ALLOW_CONNECTIONS_FROM),
        &Config::get_option(keys::OPTION_ALLOWED_IDS),
        claimed_id,
    )?;
    // Not `get_key`: that falls back to the public RustDesk key when none is set.
    let Some(server_pk) = crate::common::get_rs_pk(&Config::get_option(keys::OPTION_KEY)) else {
        return Err(fork::MSG_ID_NOT_PROVEN);
    };
    let proven =
        fork::verify_login_proof(proof, challenge, &Config::get_id(), claimed_id, |cert| {
            crate::common::decode_id_pk(cert, &server_pk).ok()
        });
    if proven {
        Ok(())
    } else {
        Err(fork::MSG_ID_NOT_PROVEN)
    }
}

// ---------------------------------------------------------------------------------------------
// UI entry points. They ride on the existing string-keyed `main_get_common`, so the Flutter
// bridge does not have to be regenerated for them.
// ---------------------------------------------------------------------------------------------

const UI_SERVER_SETUP: &str = "itdesk-server-setup:";

/// `Some(answer)` when `key` is one of this fork's; `None` leaves it to upstream.
pub fn ui_get_common(key: &str) -> Option<String> {
    let json = key.strip_prefix(UI_SERVER_SETUP)?;
    Some(server_setup(json).to_owned())
}

/// The setup dialog's OK button. `json` is `{"server": .., "key": .., "password": ..}`; the
/// password is empty for a server without one. The three are tried against the server and
/// stored only if it accepts them. Returns "ok", "invalid" (address or key missing), "wrong"
/// (the server refused the key or the password) or "unreachable". Blocks; call it off the UI
/// thread.
fn server_setup(json: &str) -> &'static str {
    let Ok(mut input) = serde_json::from_str::<std::collections::HashMap<String, String>>(json)
    else {
        return "invalid";
    };
    let mut field = |name: &str| input.remove(name).unwrap_or_default().trim().to_owned();
    let (server, key, password) = (field("server"), field("key"), field("password"));
    if !fork::server_is_configured(&server) || key.is_empty() {
        return "invalid";
    }
    let secret = if password.is_empty() {
        String::new()
    } else {
        fork::access_secret(&password)
    };
    let answer = try_server(
        crate::check_port(&server, RENDEZVOUS_PORT),
        key.clone(),
        secret.clone(),
    );
    if answer == "ok" {
        // Outside the runtime above: storing an option runs its own.
        let set = |k: &str, v: String| crate::ui_interface::set_option(k.to_owned(), v);
        set(keys::OPTION_KEY, key);
        set(keys::OPTION_SERVER_ACCESS, secret);
        set(keys::OPTION_SERVER_SETUP, "Y".to_owned());
        // Last: this is the one the service reconnects on.
        set(keys::OPTION_CUSTOM_RENDEZVOUS_SERVER, server);
        *ID_CERT.lock().unwrap() = None;
    }
    answer
}

#[tokio::main(flavor = "current_thread")]
async fn try_server(server: String, key: String, secret: String) -> &'static str {
    // Any ID does: the server checks the key and the access token before it looks the ID up.
    match request_id_cert(&server, &key, &secret, &Config::get_id()).await {
        Ok(_) => "ok",
        Err(err) if err.to_string() == ERR_NOT_REGISTERED => "ok",
        Err(err) if err.to_string() == ERR_WRONG_PASSWORD => "wrong",
        Err(err) => {
            log::warn!("could not reach the server at {server}: {err}");
            "unreachable"
        }
    }
}
