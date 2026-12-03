// Attacker in the middle. Start the server first, then this, then the client:
//   cargo run --bin attacker
// The client connects to CLIENT_ADDRESS, believing it is the server. The attacker accepts that
// connection, opens its own connection to the real server at SERVER_ADDRESS, and relays every byte.
// It sees every TLS record, but it has no key to decrypt them.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::thread;
use tls_mitm_demo::{
    readable_text, record_type_name, take_record, CLIENT_ADDRESS, RECORD_HEADER_LEN, SERVER_ADDRESS,
};

fn main() {
    if let Err(error) = run() {
        eprintln!("Error: {error}"); // E.g. the port is in use: is another attacker still running?
        std::process::exit(1);
    }
}

fn run() -> io::Result<()> {
    // (1) Choose what to do with the client's messages.
    println!("1: Eavesdrop (relay unchanged)\n2: Tamper (flip one bit in each client message)");
    print!("Choose a mode: ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let tamper = input.trim() == "2";

    // (2) Listen where the client expects the server.
    let listener = TcpListener::bind(CLIENT_ADDRESS)?;
    println!("Attacker listening on {CLIENT_ADDRESS}, relaying to {SERVER_ADDRESS}. Press Ctrl+C to stop.");

    for client in listener.incoming() {
        let client = match client {
            Ok(client) => client,
            Err(error) => {
                eprintln!("Accept failed: {error}");
                continue;
            }
        };
        println!("\nClient connected; opening a connection to the real server.");
        if let Err(error) = intercept(client, tamper) {
            eprintln!("Relay failed: {error}");
        }
        println!("Connection closed.");
    }
    Ok(())
}

// (3) Relay both directions at once: one thread per direction.
fn intercept(client: TcpStream, tamper: bool) -> io::Result<()> {
    let server = TcpStream::connect(SERVER_ADDRESS)?;
    let (client_reader, server_writer) = (client.try_clone()?, server.try_clone()?);
    let upstream =
        thread::spawn(move || relay("Client -> Server", client_reader, server_writer, tamper));
    relay("Server -> Client", server, client, false);
    let _ = upstream.join();
    Ok(())
}

// (4) Read bytes, cut them into TLS records, show each record, and forward it.
fn relay(direction: &str, mut from: TcpStream, mut to: TcpStream, tamper: bool) {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut encrypted_records = 0;
    'reading: loop {
        let n = match from.read(&mut chunk) {
            Ok(0) | Err(_) => break, // This side closed the connection.
            Ok(n) => n,
        };
        buffer.extend_from_slice(&chunk[..n]);

        while let Some(mut record) = take_record(&mut buffer) {
            if record[0] == 20 {
                // A dummy ChangeCipherSpec record, kept in TLS 1.3 only for old network devices.
                // It carries no data: forward it without printing.
                if to.write_all(&record).is_err() {
                    break 'reading;
                }
                continue;
            }
            let mut report = format!(
                "\n[{direction}] {}, {} bytes\n",
                record_type_name(&record),
                record.len()
            );
            let shown = record.len().min(48);
            report += &format!("  bytes: {}", hex(&record[..shown]));
            if shown < record.len() {
                report += " ...";
            }
            report += "\n";
            if record[0] == 22 {
                // Plaintext handshake: look for names, e.g. the server name (SNI) in ClientHello.
                let text = readable_text(&record[RECORD_HEADER_LEN..]);
                if !text.is_empty() {
                    report += &format!("  readable text: {text:?}\n");
                }
            }

            // The client's first encrypted record is its handshake Finished message;
            // the records after it carry the messages typed by the user.
            if record[0] == 23 {
                // AEAD hides the content, not the length: payload = plaintext + 1 type byte + 16-byte tag.
                let payload_len = record.len() - RECORD_HEADER_LEN;
                report += &format!(
                    "  content unreadable; length leaks: at most {} bytes of plaintext\n",
                    payload_len.saturating_sub(17)
                );
                encrypted_records += 1;
                if tamper && encrypted_records >= 2 {
                    let last = record.len() - 1;
                    record[last] ^= 0x01; // Flip one bit of the AEAD tag.
                    report += "  TAMPERED: flipped one bit before forwarding.\n";
                }
            }
            print!("{report}"); // One print per record, so the two threads do not interleave lines.

            if to.write_all(&record).is_err() {
                break 'reading;
            }
        }
    }
    let _ = to.shutdown(Shutdown::Write); // Pass the end of the stream on to the other side.
}

fn hex(bytes: &[u8]) -> String {
    let parts: Vec<String> = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    parts.join(" ")
}
