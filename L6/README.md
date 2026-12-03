# Lecture 6

- [TLS_demo](TLS_demo/): A TLS 1.3 server and client using rustls, over TCP sockets on 127.0.0.1:4433.
- [TLS_MITM_demo](TLS_MITM_demo/): The same server and client, with an attacker in the middle that relays and shows every TLS record.

TLS combines the pieces from earlier lectures: a DH key exchange (X25519, Lecture 4), a certificate chain (Lecture 5), a signature by the server's certificate key (ECDSA P-256), HKDF for the key schedule, and AEAD for the records (Lectures 1-3).

## Running

Run all commands inside `TLS_demo`. First generate the certificates:

```bash
cd TLS_demo
cargo run --bin gen_cert
```

This writes `certs/ca.pem` (a self-signed CA certificate, trusted by the client), `certs/server.pem` (a certificate for `localhost`, signed by the CA), and `certs/server.key` (the server's secret key). Git ignores `certs/`; each run of `gen_cert` creates new keys.

Then start the server in one terminal and the client in another:

```bash
cargo run --bin server   # Terminal 1: start this first.
cargo run --bin client   # Terminal 2: type messages; 'exit' quits.
```

The client prints the negotiated protocol, key exchange group, and cipher suite, then sends each line you type. The server answers with `echo: <line>`.

## Using rustls

Both sides use rustls in the same four steps:

1. A config, built once: `ServerConfig` holds the server's certificate and secret key; `ClientConfig` holds the CA certificate the client trusts (`src/lib.rs`).
2. A connection per client: `ServerConnection` / `ClientConnection`. This is only the TLS state machine; it does no I/O.
3. `StreamOwned::new(connection, tcp)` pairs it with a TCP socket. Reading and writing this stream decrypts and encrypts records.
4. The handshake (`complete_io` until `is_handshaking()` is false), then read and write as on a plain socket. The client ends with `send_close_notify`.

## Things to try

- Run `gen_cert` again while the server is still running. The server keeps the old certificate, the client trusts the new CA, and the handshake fails with `invalid peer certificate: BadSignature`. Restart the server to fix it.
- Change `SERVER_NAME` in `src/lib.rs` to another name and rebuild only the client: the certificate no longer matches the name, and the handshake fails.
- Read `certs/server.pem` with Lecture 5's X509_demo: enter `../../L6/TLS_demo/certs/server.pem`.

```bash
cargo test # Runs a server and client in one process and checks the handshake.
```

## Attacker in the middle

`TLS_MITM_demo` adds a fourth program, `attacker`. The server now listens on 127.0.0.1:4434; the attacker listens on 127.0.0.1:4433, where the client expects the server. For every client, the attacker opens its own connection to the real server and relays every byte in both directions, printing each TLS record on the way.

```bash
cd TLS_MITM_demo
cargo run --bin gen_cert
cargo run --bin server     # Terminal 1: start this first.
cargo run --bin attacker   # Terminal 2: choose 1 (eavesdrop) or 2 (tamper).
cargo run --bin client     # Terminal 3: type messages; 'exit' quits.
```

What the attacker sees:

- `ClientHello` and `ServerHello` are plaintext. The server name (SNI) `localhost` is readable in `ClientHello`.
- Everything after them, including the server's certificate, is `ApplicationData`: AEAD ciphertext. The attacker has no key, because the keys come from the DH key exchange.
- The length is not hidden. An encrypted record carries the plaintext, 1 content-type byte, and a 16-byte tag, so `hello TLS` (10 bytes with the newline) shows up as at most 10 bytes of plaintext.

The server still prints the decrypted messages, as in `TLS_demo`.

In mode 2 the attacker flips one bit in each message the client types. The AEAD tag no longer verifies: the server stops with `cannot decrypt peer's message`, and the client receives the alert `BadRecordMac`.

Relaying is all this attacker can do. To read the messages, it would have to run its own TLS handshake with the client, but it has no certificate for `localhost` signed by the CA the client trusts, so the client would reject it, as with `invalid peer certificate` above.

```bash
cargo test # Also checks how the attacker cuts the byte stream into records.
```
