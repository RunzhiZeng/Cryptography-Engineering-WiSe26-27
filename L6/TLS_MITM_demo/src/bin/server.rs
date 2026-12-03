// TLS server. Run it first, in its own terminal: cargo run --bin server
// It serves one client at a time and answers every line with "echo: <line>".

use rustls::{ServerConnection, StreamOwned};
use std::io::{self, BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use tls_mitm_demo::{
    print_handshake_info, server_config, SERVER_ADDRESS, SERVER_CERT_FILE, SERVER_KEY_FILE,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}"); // Display, not Debug: a readable message.
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // (1) Load the certificate and secret key written by gen_cert.
    let cert_pem = std::fs::read_to_string(SERVER_CERT_FILE).map_err(|error| {
        format!("Cannot read {SERVER_CERT_FILE} ({error}). Run gen_cert first.")
    })?;
    let key_pem = std::fs::read_to_string(SERVER_KEY_FILE)?;
    let config = server_config(&cert_pem, &key_pem)?;

    // (2) Open a TCP socket and wait for clients.
    let listener = TcpListener::bind(SERVER_ADDRESS)?;
    println!("TLS server listening on {SERVER_ADDRESS}. Press Ctrl+C to stop.");

    for tcp in listener.incoming() {
        let tcp = match tcp {
            Ok(tcp) => tcp,
            Err(error) => {
                eprintln!("Accept failed: {error}");
                continue;
            }
        };
        println!("\nConnection from {}", tcp.peer_addr()?); // With the attacker in between, this is the attacker.

        // (3) Run TLS on top of the TCP connection. The ServerConnection is only the TLS state
        // machine and does no I/O; StreamOwned pairs it with the socket (tls.conn and tls.sock),
        // so reading and writing `tls` decrypts and encrypts records.
        let connection = ServerConnection::new(config.clone())?;
        let mut tls = StreamOwned::new(connection, tcp);
        match serve(&mut tls) {
            Ok(()) => println!("Client closed the connection."),
            Err(error) => eprintln!("Connection ended: {error}"),
        }
    }
    Ok(())
}

fn serve(tls: &mut StreamOwned<ServerConnection, TcpStream>) -> io::Result<()> {
    // (4) Handshake: DH key exchange, then the server signs the transcript with its certificate key.
    // complete_io sends and receives over tls.sock what tls.conn needs. The first read would also
    // run the handshake; doing it here first lets us print the result.
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    print_handshake_info(&tls.conn);

    // (5) Read lines and answer each. On the network, every record is AEAD-encrypted.
    // BufReader adds read_line; get_mut() reaches the TLS stream inside it for writing.
    let mut reader = BufReader::new(tls);
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            return Ok(()); // The client sent close_notify.
        }
        let message = line.trim_end();
        println!("Received (decrypted): {message}");
        reader
            .get_mut()
            .write_all(format!("echo: {message}\n").as_bytes())?;
        reader.get_mut().flush()?;
    }
}
