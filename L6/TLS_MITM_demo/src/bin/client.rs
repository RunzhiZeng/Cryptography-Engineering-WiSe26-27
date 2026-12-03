// TLS client. Start the server first, then run this in a second terminal: cargo run --bin client
// Type a message to send it; type 'exit' to quit.

use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use std::io::{self, BufRead, BufReader, Write};
use std::net::TcpStream;
use tls_mitm_demo::{
    client_config, print_handshake_info, CA_CERT_FILE, CLIENT_ADDRESS, SERVER_NAME,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}"); // Display, not Debug: a readable message.
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // (1) Trust only the CA certificate. The client never sees the server's secret key.
    let ca_pem = std::fs::read_to_string(CA_CERT_FILE)
        .map_err(|error| format!("Cannot read {CA_CERT_FILE} ({error}). Run gen_cert first."))?;
    let config = client_config(&ca_pem)?;

    // (2) Open a TCP connection to the server. The client does not know that the attacker
    // is listening at CLIENT_ADDRESS and relaying to the real server.
    let tcp = TcpStream::connect(CLIENT_ADDRESS).map_err(|error| {
        format!("Cannot connect to {CLIENT_ADDRESS} ({error}). Start the server and the attacker first.")
    })?;

    // (3) Run TLS on top of it. SERVER_NAME is the name the server's certificate must contain.
    // As in the server, StreamOwned pairs the TLS state machine (tls.conn) with the socket (tls.sock).
    let connection = ClientConnection::new(config, ServerName::try_from(SERVER_NAME)?)?;
    let mut tls = StreamOwned::new(connection, tcp);

    // (4) Handshake: DH key exchange; the client checks the certificate chain, the name,
    // and the server's signature. Any failure stops here with an error.
    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|error| format!("Handshake failed: {error}"))?;
    }
    println!("Connected to {SERVER_NAME} ({CLIENT_ADDRESS}).");
    print_handshake_info(&tls.conn);
    if let Some(chain) = tls.conn.peer_certificates() {
        println!(
            "Server certificate verified against {CA_CERT_FILE} ({} certificate sent).",
            chain.len()
        );
    }

    // (5) Send each typed line and print the reply.
    // BufReader adds read_line; get_mut() reaches the TLS stream inside it for writing.
    let mut reader = BufReader::new(tls);
    let mut reply = String::new();
    loop {
        print!("\nMessage> ");
        io::stdout().flush()?;
        let mut input = String::new();
        if io::stdin().read_line(&mut input)? == 0 {
            break; // EOF.
        }
        let message = input.trim();
        if message.eq_ignore_ascii_case("exit") {
            break;
        }

        reader
            .get_mut()
            .write_all(format!("{message}\n").as_bytes())?;
        reader.get_mut().flush()?;
        reply.clear();
        if reader.read_line(&mut reply)? == 0 {
            println!("Server closed the connection.");
            break;
        }
        println!("Reply: {}", reply.trim_end());
    }

    // (6) close_notify tells the server that no more data follows, so a cut-off connection
    // cannot be mistaken for the end of the conversation.
    let tls = reader.get_mut();
    tls.conn.send_close_notify();
    tls.conn.complete_io(&mut tls.sock)?;
    println!("Exit.");
    Ok(())
}
