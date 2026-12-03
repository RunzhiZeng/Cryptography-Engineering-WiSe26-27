// Run once, before the server: cargo run --bin gen_cert
// Writes the CA certificate, the server certificate, and the server's secret key into certs/.

use tls_mitm_demo::{
    generate_certificates, CA_CERT_FILE, SERVER_CERT_FILE, SERVER_KEY_FILE, SERVER_NAME,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let certificates = generate_certificates()?;

    std::fs::create_dir_all("certs")?;
    std::fs::write(CA_CERT_FILE, &certificates.ca_cert_pem)?;
    std::fs::write(SERVER_CERT_FILE, &certificates.server_cert_pem)?;
    std::fs::write(SERVER_KEY_FILE, &certificates.server_key_pem)?; // Secret: in a real server, protect this file.

    println!("Wrote {CA_CERT_FILE}: self-signed CA certificate (the client trusts this).");
    println!("Wrote {SERVER_CERT_FILE}: certificate for '{SERVER_NAME}', signed by the CA.");
    println!("Wrote {SERVER_KEY_FILE}: the server's secret key.");
    println!("To inspect them, run L5/X509_demo and enter ../../L6/TLS_MITM_demo/certs/server.pem");
    Ok(())
}
