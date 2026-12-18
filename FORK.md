# ITDESK: relay-only fork of RustDesk (client)

Based on upstream `rustdesk/rustdesk` commit `4bc7c92123808c7d10289b0792b87504feedd9dd`
(version 1.5.5). `libs/hbb_common` is not modified and stays at the upstream pin
(`4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae`). It needs the matching server fork.

The rules, and the reasons for them, are in `src/fork.rs`; `src/fork_net.rs` is the
network/IPC glue. Search the tree for `fork::` and `fork_net::` to find every place that
asks them.

## What is different from upstream

1. **Name.** The application is ITDESK: window titles, tray, install directory, Windows
   service, config directory. Icons, the logo and the file name of the built executable are
   still upstream's build assets.
2. **Relay-only.** No session is carried peer to peer: no TCP/UDP/IPv6 punch, no WebRTC, no
   same-LAN shortcut, no connection to an IP address or `id@other-server`, no direct-IP
   listener, no LAN discovery.
3. **Its own server, asked for on first start.** The first start shows a dialog for the
   server address, its public key and, if the server has one, its access password. The three
   are tried against the server and kept only if it accepts them; Settings > Security >
   Server opens the same dialog later. Until a server is set the app is offline: the
   fallback to the public RustDesk servers is gone (the address defaults to a name that
   never resolves). Upstream update checks are off.
4. **Server password.** Optional, set on the server as `ACCESS_PASSWORD`. It is not stored
   and not sent: the device keeps a derived secret, and each request carries a token derived
   from that secret and from what the request is for.
5. **No device passwords.** The home screen shows the device ID and **Allow connections
   from:** with a field of IDs.
   - Checked: every ID in the field can connect, without a password and without a prompt.
   - Unchecked (default): nobody can connect.
6. **Proof of identity.** Since no password stands between a caller and the device, the
   caller's ID is not taken on its word. A login carries a signature made with the caller's
   device key, together with the server-signed public key for the caller's ID; the called
   device checks both against the key of the server it is set up with. Knowing an allowed
   ID is therefore not enough to connect as it.

## Building

The upstream build (`python3 build.py --flutter`, or the upstream workflows), with nothing
to configure: the server is entered in the app.

Optionally a build can ship values prefilled, by editing the literals in `src/fork.rs` or
setting build variables: `FORK_ID_SERVER` and `FORK_SERVER_KEY` (shown prefilled in the
setup dialog) and `FORK_TRUSTED_IDS` (prefilled in "Allow connections from").

The public key is the content of `id_ed25519.pub` on the server. The server must run with
its generated key pair (`KEY=_`, the default of the Arch config): without it the server
cannot sign public keys and no login can be verified.

## Server ports this client uses

TCP 21115 (online status), TCP+UDP 21116 (registration and signalling), TCP 21117 (relay).

## Not covered

- The legacy Sciter UI (`src/ui/`) is unchanged. The Flutter UI is the one that is built.
- New UI strings are English only (no entries added under `src/lang/`).
- Icons, logo, executable file name, macOS bundle name and the Android package id are
  still upstream's.
- A device registers its ID with a server as soon as the address is known, also with a wrong
  password; without the right one it can neither connect nor be connected to.
- The server address and key can be changed on the device by whoever can open its settings.
  They are the device's trust anchor: the key decides whose word on IDs it accepts.
- Upstream unit tests that log in with a device password describe upstream, not this build.
  `cargo test fork` runs the tests of the fork's own rules.
- Devices running upstream RustDesk cannot connect to an ITDESK device (they cannot prove
  their ID), and an ITDESK device cannot be reached with a password.
