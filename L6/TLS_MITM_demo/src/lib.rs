// Settings and helpers shared by the four programs in src/bin:
//   gen_cert: generate the certificates (run once, first).
//   server:   TLS server (terminal 1).
//   attacker: sits between client and server and relays every byte (terminal 2).
//   client:   TLS client (terminal 3).

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer}; // PemObject: read PEM files.
use rustls::{ClientConfig, CommonState, RootCertStore, ServerConfig};
use std::error::Error;
use std::sync::Arc;

pub const SERVER_ADDRESS: &str = "127.0.0.1:4434"; // The real server listens here.
pub const CLIENT_ADDRESS: &str = "127.0.0.1:4433"; // The client connects here; the attacker listens here.
pub const SERVER_NAME: &str = "localhost"; // The name in the server certificate; the client checks it.
pub const CA_CERT_FILE: &str = "certs/ca.pem"; // The client trusts this certificate.
pub const SERVER_CERT_FILE: &str = "certs/server.pem"; // The server sends this certificate.
pub const SERVER_KEY_FILE: &str = "certs/server.key"; // Only the server reads this secret key.

pub struct GeneratedCertificates {
    pub ca_cert_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
}

// A small hierarchy, like the chain in L5/X509_demo: a self-signed CA signs the server certificate.
// Both keys are ECDSA P-256 (rcgen's default). The CA's secret key is not returned:
// after signing the server certificate, this demo no longer needs it.
pub fn generate_certificates() -> Result<GeneratedCertificates, rcgen::Error> {
    // (1) The CA: a key pair and a self-signed certificate that may sign other certificates.
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Cryptography Engineering Demo CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let ca = Issuer::new(ca_params, ca_key);

    // (2) The server: its own key pair, and a certificate for SERVER_NAME signed by the CA.
    let server_key = KeyPair::generate()?;
    let mut server_params = CertificateParams::new(vec![SERVER_NAME.to_string()])?; // DNS name in SAN.
    server_params
        .distinguished_name
        .push(DnType::CommonName, SERVER_NAME);
    let server_cert = server_params.signed_by(&server_key, &ca)?;

    Ok(GeneratedCertificates {
        ca_cert_pem: ca_cert.pem(),
        server_cert_pem: server_cert.pem(),
        server_key_pem: server_key.serialize_pem(),
    })
}

// Server side: send the certificate, and prove possession of its secret key during the handshake.
// No client certificate is requested (as for most websites).
// The config is built once and shared by all connections, hence Arc. builder() uses the ring
// crypto provider, the only one enabled in Cargo.toml.
pub fn server_config(
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<Arc<ServerConfig>, Box<dyn Error>> {
    let mut chain = Vec::new();
    for certificate in CertificateDer::pem_slice_iter(server_cert_pem.as_bytes()) {
        chain.push(certificate?);
    }
    let key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes())?;
    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    Ok(Arc::new(config))
}

// Client side: trust only the CA certificate. During the handshake, rustls checks that the
// server's certificate is signed by this CA, is valid now, and names SERVER_NAME.
pub fn client_config(ca_cert_pem: &str) -> Result<Arc<ClientConfig>, Box<dyn Error>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_slice(ca_cert_pem.as_bytes())?)?;
    let config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

// What the handshake agreed on. These are the building blocks from earlier lectures:
// DH key exchange (L4), AEAD and hash for the record layer and HKDF key schedule (L1-L3).
pub fn print_handshake_info(connection: &CommonState) {
    if let Some(version) = connection.protocol_version() {
        println!("Protocol: {version:?}");
    }
    if let Some(group) = connection.negotiated_key_exchange_group() {
        println!("Key exchange (DH group): {:?}", group.name());
    }
    if let Some(suite) = connection.negotiated_cipher_suite() {
        println!("Cipher suite (AEAD + hash): {:?}", suite.suite());
    }
}

// A TLS record: 1-byte content type, 2-byte version, 2-byte length, then the payload.
// The attacker sees these records on the wire; this is all it can parse.
pub const RECORD_HEADER_LEN: usize = 5;

// Remove one complete record from the front of the buffer, if one has fully arrived.
// TCP delivers a byte stream, so a read may hold part of a record or several records.
pub fn take_record(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    if buffer.len() < RECORD_HEADER_LEN {
        return None;
    }
    let payload_len = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
    if buffer.len() < RECORD_HEADER_LEN + payload_len {
        return None;
    }
    Some(buffer.drain(..RECORD_HEADER_LEN + payload_len).collect())
}

// The record's content type. In TLS 1.3, only ClientHello and ServerHello are sent in the clear.
// Everything after them, including the server's certificate, is sent as encrypted ApplicationData.
pub fn record_type_name(record: &[u8]) -> &'static str {
    match record.first() {
        Some(21) => "Alert",
        Some(22) => match record.get(RECORD_HEADER_LEN) {
            Some(1) => "Handshake: ClientHello (plaintext)",
            Some(2) => "Handshake: ServerHello (plaintext)",
            _ => "Handshake (plaintext)",
        },
        Some(23) => "ApplicationData (encrypted)",
        _ => "Unknown",
    }
}

// Runs of at least 6 printable ASCII characters: text an eavesdropper can read directly.
pub fn readable_text(bytes: &[u8]) -> Vec<String> {
    let mut runs = Vec::new();
    let mut current = String::new();
    for &byte in bytes {
        if byte.is_ascii_graphic() || byte == b' ' {
            current.push(byte as char);
        } else {
            if current.len() >= 6 {
                runs.push(current.clone());
            }
            current.clear();
        }
    }
    if current.len() >= 6 {
        runs.push(current);
    }
    runs
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConnection, ServerConnection, StreamOwned};
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    // Server in a thread, client here: handshake over a real TCP socket, then one echo.
    fn connect(
        client_trusts: &str,
        certificates: &GeneratedCertificates,
    ) -> Result<String, Box<dyn Error>> {
        let server = server_config(&certificates.server_cert_pem, &certificates.server_key_pem)?;
        let listener = TcpListener::bind("127.0.0.1:0")?; // Port 0: any free port.
        let address = listener.local_addr()?;
        thread::spawn(move || {
            if let Ok((tcp, _)) = listener.accept() {
                if let Ok(connection) = ServerConnection::new(server) {
                    let mut tls = StreamOwned::new(connection, tcp);
                    let mut line = String::new();
                    if BufReader::new(&mut tls).read_line(&mut line).is_ok() {
                        let _ = tls.write_all(format!("echo: {line}").as_bytes());
                        let _ = tls.flush();
                    }
                }
            }
        });

        let client = client_config(client_trusts)?;
        let connection = ClientConnection::new(client, ServerName::try_from(SERVER_NAME)?)?;
        let mut tls = StreamOwned::new(connection, TcpStream::connect(address)?);
        while tls.conn.is_handshaking() {
            tls.conn.complete_io(&mut tls.sock)?;
        }
        tls.write_all(b"hello\n")?;
        let mut reply = String::new();
        BufReader::new(&mut tls).read_line(&mut reply)?;
        Ok(reply)
    }

    #[test]
    fn records_are_cut_from_a_byte_stream() {
        let mut buffer = vec![23, 3, 3, 0, 2, 0xaa, 0xbb, 21, 3, 3]; // One record, then a partial one.
        assert_eq!(
            take_record(&mut buffer),
            Some(vec![23, 3, 3, 0, 2, 0xaa, 0xbb])
        );
        assert_eq!(take_record(&mut buffer), None);
        buffer.extend_from_slice(&[0, 2, 2, 40]); // The rest of the alert arrives.
        assert_eq!(
            record_type_name(&take_record(&mut buffer).unwrap()),
            "Alert"
        );
        assert!(buffer.is_empty());
    }

    #[test]
    fn readable_text_finds_names() {
        assert_eq!(
            readable_text(b"\x00\x09localhost\x01ab\x02"),
            vec!["localhost"]
        );
    }

    #[test]
    fn handshake_and_echo() {
        let certificates = generate_certificates().unwrap();
        let reply = connect(&certificates.ca_cert_pem, &certificates).unwrap();
        assert_eq!(reply, "echo: hello\n");
    }

    #[test]
    fn client_rejects_a_server_from_another_ca() {
        let certificates = generate_certificates().unwrap();
        let other_ca = generate_certificates().unwrap().ca_cert_pem;
        let error = connect(&other_ca, &certificates).unwrap_err();
        assert!(
            error.to_string().contains("invalid peer certificate"),
            "{error}"
        );
    }
}
