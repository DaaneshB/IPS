//! Is this source real? The kernel's connection table knows which connections
//! completed a handshake; an ACK flag alone is evidence, not proof.
//!
//! Only asked when ipsd did not see the handshake itself (`flows.rs`).

use crate::tool::{Runner, TIMEOUT};

/// What conntrack says about one connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proof {
    Confirmed,
    NoSuchFlow,
    /// It could not be asked. Never taken for proof.
    Unknown(String),
}

/// Whether conntrack can be asked at all; an error says why not.
pub fn works(runner: &dyn Runner) -> Result<(), String> {
    match runner.run(&["conntrack".into(), "-C".into()], TIMEOUT) {
        Ok(o) if o.code == 0 => Ok(()),
        Ok(o) => Err(o.stderr.trim().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

/// Look up the exact connection that carried the detection. Without the
/// ports, any flow from the address counted, and the operator's own address
/// always has one, so spoofed ACKs "from" it could get the operator
/// firewalled off the box.
pub fn ask(runner: &dyn Runner, ip: &str, src_port: u16, dst: &str, dst_port: u16) -> Proof {
    match runner.run(&command(ip, src_port, dst, dst_port), TIMEOUT) {
        Ok(o) if o.code == 0 && handshake_in(&o.stdout) => Proof::Confirmed,
        Ok(o) if o.code == 0 || o.stderr.contains("doesn't exist") => Proof::NoSuchFlow,
        Ok(o) => Proof::Unknown(format!("conntrack: {}", o.stderr.trim())),
        Err(e) => Proof::Unknown(format!("conntrack: {e}")),
    }
}

/// `-G` for one entry, not `-L`, which walks the kernel's whole table.
fn command(ip: &str, src_port: u16, dst: &str, dst_port: u16) -> Vec<String> {
    let (sport, dport) = (src_port.to_string(), dst_port.to_string());
    [
        "conntrack",
        "-G",
        "-p",
        "tcp",
        "-s",
        ip,
        "-d",
        dst,
        "--sport",
        &sport,
        "--dport",
        &dport,
    ]
    .map(String::from)
    .to_vec()
}

/// conntrack TCP states that do not prove a completed handshake.
///
/// CLOSE is one of them, ASSURED or not. A forger who sends a SYN and then
/// bare ACKs with guessed numbers gets the entry to ESTABLISHED and ASSURED
/// within some 70,000 packets, because conntrack accepts a wide window of
/// them; the host knows better and answers with a RST, which makes it CLOSE.
const PRE_HANDSHAKE: [&str; 5] = ["NONE", "SYN_SENT", "SYN_SENT2", "SYN_RECV", "CLOSE"];

/// Whether conntrack's output holds a TCP flow past the handshake. Any
/// later state counts, TIME_WAIT included (a short request is often over by
/// the time the blocker looks), but only with `[ASSURED]`: with
/// the default nf_conntrack_tcp_loose=1 a lone mid-stream ACK is picked up as
/// ESTABLISHED, so the state alone is not proof. The kernel's RST to a forged
/// ACK does not set ASSURED.
fn handshake_in(output: &str) -> bool {
    output.lines().any(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        parts.len() > 3
            && parts[0] == "tcp"
            && parts[3].chars().any(|c| c.is_alphabetic())
            && parts[3] == parts[3].to_uppercase()
            && !PRE_HANDSHAKE.contains(&parts[3])
            && parts.contains(&"[ASSURED]")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_question_names_the_whole_connection() {
        assert_eq!(
            command("192.0.2.4", 40000, "192.0.2.1", 80).join(" "),
            "conntrack -G -p tcp -s 192.0.2.4 -d 192.0.2.1 --sport 40000 --dport 80"
        );
    }

    #[test]
    fn conntrack_states() {
        let est = "tcp      6 431999 ESTABLISHED src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80 [ASSURED]\n";
        let tw = "tcp      6 100 TIME_WAIT src=192.0.2.9 dst=192.0.2.1 [ASSURED]\n";
        // A lone spoofed ACK picked up under nf_conntrack_tcp_loose=1.
        let loose =
            "tcp      6 300 ESTABLISHED src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80 [UNREPLIED]\n";
        let rst = "tcp      6 9 CLOSE src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80\n";
        let closed = "tcp      6 9 CLOSE src=192.0.2.9 dst=192.0.2.1 sport=1 dport=80 [ASSURED]\n";
        assert!(!handshake_in(loose));
        assert!(!handshake_in(rst));
        assert!(!handshake_in(closed), "a forger can get this far");
        let syn = "tcp      6 100 SYN_SENT src=192.0.2.9 dst=192.0.2.1\ntcp 6 50 SYN_RECV src=x\n";
        assert!(handshake_in(est));
        assert!(handshake_in(tw));
        assert!(!handshake_in(syn));
        assert!(!handshake_in(
            "conntrack v1.4.8 (conntrack-tools): 0 flow entries have been shown.\n"
        ));
    }
}
