//! Fixture generator and live interop driver for the herrie hybrid
//! PQNoise interoperability tests.
//!
//! Generates one JSON fixture per supported hybrid pattern from the
//! pinned Clatter release, using deterministic RNG seeds so that the
//! transcripts are reproducible. Each fixture contains the exact
//! protocol name, the static and ephemeral keys of both peers, the
//! complete handshake messages as emitted by Clatter (base64) and one
//! transport ciphertext in each direction.
//!
//! Usage: `cargo run --release -- <output-directory>`
//!
//! The generator fails if a pattern cannot complete, if a message is
//! unexpectedly short, or if a second independent Clatter peer cannot
//! replay the initiator's recorded messages and regenerate the
//! responder's messages byte-for-byte.

use std::env;
use std::fs;

use clatter::crypto::cipher::ChaChaPoly;
use clatter::crypto::dh::X25519;
use clatter::crypto::hash::Blake2s;
use clatter::crypto::kem::rust_crypto_ml_kem::MlKem768;
use clatter::handshakepattern::{
    noise_hybrid_in, noise_hybrid_ik, noise_hybrid_ix, noise_hybrid_kk, noise_hybrid_kn,
    noise_hybrid_kx, noise_hybrid_nn, noise_hybrid_nk, noise_hybrid_nx, noise_hybrid_xk,
    noise_hybrid_xn, noise_hybrid_xx, HandshakePattern,
};
use clatter::traits::{Dh, Handshaker, Kem};
use clatter::bytearray::ByteArray;
use clatter::transportstate::TransportState;
use clatter::{HybridHandshakeCore, HybridHandshakeParams, KeyPair};
use rand_core::{CryptoRng, RngCore};

/// Deterministic RNG (xorshift64*), so the fixtures are reproducible
/// from the recorded seeds.
#[derive(Clone)]
struct DetRng(u64);

impl Default for DetRng {
    fn default() -> Self {
        DetRng(0x243F_6A88_85A3_08D3)
    }
}

impl DetRng {
    fn new(seed: u64) -> Self {
        DetRng(seed | 1)
    }
}

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

type DhKeyPair = KeyPair<<X25519 as Dh>::PubKey, <X25519 as Dh>::PrivateKey>;
type KemKeyPair = KeyPair<<MlKem768 as Kem>::PubKey, <MlKem768 as Kem>::SecretKey>;
type Handshake = HybridHandshakeCore<X25519, MlKem768, MlKem768, ChaChaPoly, Blake2s, DetRng>;

const MSG_BUF: usize = 16384;

/// The responder has a static key in the pre-message (`<- s`) or needs
/// one for `skem`/static-key tokens in the message sequence.
fn responder_needs_static(name: &str) -> bool {
    matches!(name, "hybridNK" | "hybridNX" | "hybridKK" | "hybridKX"
                  | "hybridXK" | "hybridXX" | "hybridIK" | "hybridIX")
}

/// The initiator has a static key in the pre-message (`-> s`) or needs
/// one for static-key tokens in the message sequence.
fn initiator_needs_static(name: &str) -> bool {
    matches!(name, "hybridKN" | "hybridKK" | "hybridKX" | "hybridXN" | "hybridXK"
                  | "hybridXX" | "hybridIN" | "hybridIK" | "hybridIX")
}

struct PatternDef {
    name: &'static str,
    ctor: fn() -> HandshakePattern,
}

fn patterns() -> Vec<PatternDef> {
    vec![
        PatternDef { name: "hybridNN", ctor: noise_hybrid_nn },
        PatternDef { name: "hybridNK", ctor: noise_hybrid_nk },
        PatternDef { name: "hybridNX", ctor: noise_hybrid_nx },
        PatternDef { name: "hybridKN", ctor: noise_hybrid_kn },
        PatternDef { name: "hybridKK", ctor: noise_hybrid_kk },
        PatternDef { name: "hybridKX", ctor: noise_hybrid_kx },
        PatternDef { name: "hybridXN", ctor: noise_hybrid_xn },
        PatternDef { name: "hybridXK", ctor: noise_hybrid_xk },
        PatternDef { name: "hybridXX", ctor: noise_hybrid_xx },
        PatternDef { name: "hybridIN", ctor: noise_hybrid_in },
        PatternDef { name: "hybridIK", ctor: noise_hybrid_ik },
        PatternDef { name: "hybridIX", ctor: noise_hybrid_ix },
    ]
}

fn payload(index: usize) -> Vec<u8> {
    format!("hybrid-payload-{}", index).into_bytes()
}

fn gen_static(seed: u64) -> (DhKeyPair, KemKeyPair) {
    let mut rng = DetRng::new(seed);
    (
        X25519::genkey_rng(&mut rng).expect("static DH keygen"),
        MlKem768::genkey_rng(&mut rng).expect("static KEM keygen"),
    )
}

#[allow(clippy::too_many_arguments)]
fn build_params(
    pattern: &HandshakePattern,
    initiator: bool,
    s: Option<(DhKeyPair, KemKeyPair)>,
    e: Option<(DhKeyPair, KemKeyPair)>,
    rs: Option<&(DhKeyPair, KemKeyPair)>,
) -> HybridHandshakeParams<'static, X25519, MlKem768, MlKem768> {
    // The Noise spec hashes the prologue even when it is empty; herrie
    // always does, so set an explicit empty prologue to make Clatter
    // hash it too instead of skipping it.
    let mut p = HybridHandshakeParams::new(pattern.clone(), initiator)
        .with_prologue(&[]);
    if let Some((dh, kem)) = s {
        p = p.with_s(dh).with_s_kem(kem);
    }
    if let Some((dh, kem)) = e {
        p = p.with_e(dh).with_e_kem(kem);
    }
    if let Some((dh, kem)) = rs {
        p = p.with_rs(dh.public.clone()).with_rs_kem(kem.public.clone());
    }
    p
}

struct Transcript {
    messages: Vec<(bool, Vec<u8>, Vec<u8>)>,
    hash: Vec<u8>,
    transport: Vec<(bool, Vec<u8>, Vec<u8>)>,
}

fn drive(pattern: &PatternDef, seed_i: u64, seed_r: u64, seed_ei: u64, seed_er: u64) -> Transcript {
    let pat = (pattern.ctor)();
    let name = pattern.name;

    let init_static = if initiator_needs_static(name) {
        Some(gen_static(seed_i))
    } else {
        None
    };
    let resp_static = if responder_needs_static(name) {
        Some(gen_static(seed_r))
    } else {
        None
    };

    // Distinct ephemeral keys per peer, generated from their own seeds
    // and recorded in the fixture, so replays can reproduce the
    // transcript exactly instead of sharing the default RNG state.
    let eph_i = gen_static(seed_ei);
    let eph_r = gen_static(seed_er);

    // The peer static is configured up front only for the static
    // pre-message; static keys inside messages always arrive on the
    // wire.
    let rs_for_i = if matches!(name, "hybridNK" | "hybridXK" | "hybridIK" | "hybridKK") {
        resp_static.as_ref()
    } else {
        None
    };
    let rs_for_r = if matches!(name, "hybridKN" | "hybridKK" | "hybridKX") {
        init_static.as_ref()
    } else {
        None
    };

    let mut i = Handshake::new(build_params(
        &pat, true, init_static.clone(), Some(eph_i), rs_for_i,
    ))
    .expect("initiator init");
    let mut r = Handshake::new(build_params(
        &pat, false, resp_static.clone(), Some(eph_r), rs_for_r,
    ))
    .expect("responder init");

    let mut messages = Vec::new();
    let mut index = 0usize;
    loop {
        let writer_is_i = if i.is_write_turn() {
            true
        } else if r.is_write_turn() {
            false
        } else {
            break;
        };
        let mut buf = vec![0u8; MSG_BUF];
        let n = if writer_is_i {
            i.write_message(&payload(index), &mut buf).expect("write_message")
        } else {
            r.write_message(&payload(index), &mut buf).expect("write_message")
        };
        assert!(n > 0, "empty message");
        let mut out = vec![0u8; MSG_BUF];
        let pn = if writer_is_i {
            r.read_message(&buf[..n], &mut out).expect("read_message")
        } else {
            i.read_message(&buf[..n], &mut out).expect("read_message")
        };
        assert_eq!(&out[..pn], &payload(index)[..], "payload mismatch");
        messages.push((writer_is_i, payload(index), buf[..n].to_vec()));
        index += 1;
    }

    let mut ti = TransportState::new(i).expect("initiator transport");
    let mut tr = TransportState::new(r).expect("responder transport");
    let hash_i = ti.get_handshake_hash().as_slice().to_vec();
    let hash_r = tr.get_handshake_hash().as_slice().to_vec();
    assert_eq!(hash_i, hash_r, "handshake hash mismatch");

    let mut transport = Vec::new();
    for (sender_is_i, plain) in [
        (true, b"transport i2r".to_vec()),
        (false, b"transport r2i".to_vec()),
    ] {
        let ct = if sender_is_i {
            ti.send_vec(&plain).expect("transport send")
        } else {
            tr.send_vec(&plain).expect("transport send")
        };
        let pt = if sender_is_i {
            tr.receive_vec(&ct).expect("transport receive")
        } else {
            ti.receive_vec(&ct).expect("transport receive")
        };
        assert_eq!(pt, plain, "transport plaintext mismatch");
        transport.push((sender_is_i, plain, ct));
    }

    Transcript { messages, hash: hash_i, transport }
}

/// Replay a recorded transcript into a fresh Clatter responder driven
/// only by the recorded seeds and the recorded initiator messages. The
/// responder must regenerate its own messages byte-for-byte and derive
/// the same handshake hash, proving the recording is internally
/// consistent.
fn replay_as_responder(
    pattern: &PatternDef,
    seed_i: u64,
    seed_r: u64,
    seed_ei: u64,
    seed_er: u64,
    messages: &[(bool, Vec<u8>, Vec<u8>)],
) -> Vec<u8> {
    let pat = (pattern.ctor)();
    let name = pattern.name;
    let resp_static = if responder_needs_static(name) {
        Some(gen_static(seed_r))
    } else {
        None
    };
    let eph_r = gen_static(seed_er);
    let (init_dh, init_kem) = gen_static(seed_i);
    let _ = (seed_ei, &init_dh, &init_kem);
    let rs_for_r = if matches!(name, "hybridKN" | "hybridKK" | "hybridKX") {
        Some(&(init_dh, init_kem))
    } else {
        None
    };

    let mut r = Handshake::new(build_params(
        &pat, false, resp_static, Some(eph_r), rs_for_r,
    ))
    .expect("replay init");
    for (writer_is_i, pay, ct) in messages {
        if *writer_is_i {
            let mut out = vec![0u8; MSG_BUF];
            let n = r.read_message(ct, &mut out).expect("replay read_message");
            assert_eq!(&out[..n], pay, "replay payload mismatch");
        } else {
            let mut out = vec![0u8; MSG_BUF];
            let n = r.write_message(pay, &mut out).expect("replay write_message");
            assert_eq!(&out[..n], ct.as_slice(), "replay message mismatch");
        }
    }
    let tr = TransportState::new(r).expect("replay transport");
    tr.get_handshake_hash().as_slice().to_vec()
}

fn b64(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let out_dir = env::args().nth(1).unwrap_or_else(|| ".".to_string());
    fs::create_dir_all(&out_dir).expect("create output directory");

    // Deterministic per-pattern seeds; recorded in the manifest so the
    // fixtures can be replayed.
    let seed_base: u64 = 0xC1A7_7E52;

    let mut manifest = String::new();
    manifest.push_str("{\n");
    manifest.push_str("  \"clatter_version\": \"2.3.0\",\n");
    manifest.push_str("  \"clatter_source\": \"https://github.com/jmlepisto/clatter\",\n");
    manifest.push_str("  \"clatter_tag\": \"clatter-v2.3.0\",\n");
    manifest.push_str("  \"generator\": \"herrie test/clatter_interop fixture generator\",\n");
    manifest.push_str("  \"profile\": {\n");
    manifest.push_str("    \"dh\": \"X25519\",\n");
    manifest.push_str("    \"ekem\": \"ML-KEM-768 (RustCrypto ml-kem)\",\n");
    manifest.push_str("    \"skem\": \"ML-KEM-768 (RustCrypto ml-kem)\",\n");
    manifest.push_str("    \"cipher\": \"ChaCha20Poly1305\",\n");
    manifest.push_str("    \"hash\": \"BLAKE2s\"\n");
    manifest.push_str("  },\n");
    manifest.push_str("  \"rng\": \"deterministic xorshift64*, seeds recorded per pattern\",\n");
    manifest.push_str("  \"seed_base\": \"0xC1A77E52\",\n");
    manifest.push_str("  \"patterns\": [\n");

    let defs = patterns();
    for (idx, def) in defs.iter().enumerate() {
        let seed_i = seed_base + 4 * idx as u64;
        let seed_r = seed_base + 4 * idx as u64 + 1;
        let seed_ei = seed_base + 4 * idx as u64 + 2;
        let seed_er = seed_base + 4 * idx as u64 + 3;

        let transcript = drive(def, seed_i, seed_r, seed_ei, seed_er);
        let replay_hash = replay_as_responder(
            def, seed_i, seed_r, seed_ei, seed_er, &transcript.messages);
        assert_eq!(replay_hash, transcript.hash, "replay hash mismatch for {}", def.name);

        let (init_dh, init_kem) = gen_static(seed_i);
        let (resp_dh, resp_kem) = gen_static(seed_r);
        let (init_edh, init_ekem) = gen_static(seed_ei);
        let (resp_edh, resp_ekem) = gen_static(seed_er);

        let mut json = String::new();
        json.push_str("{\n");
        json.push_str(&format!("  \"pattern\": \"{}\",\n", def.name));
        json.push_str(&format!(
            "  \"protocol_name\": \"Noise_{}_25519+MLKEM768_ChaChaPoly_BLAKE2s\",\n",
            def.name));
        json.push_str(&format!(
            "  \"seeds\": {{\"initiator_static\": \"0x{:016x}\", \"responder_static\": \"0x{:016x}\", \"initiator_ephemeral\": \"0x{:016x}\", \"responder_ephemeral\": \"0x{:016x}\"}},\n",
            seed_i, seed_r, seed_ei, seed_er));
        json.push_str("  \"keys\": {\n");
        for (name, dh, kem, last) in [
            ("initiator_static", &init_dh, &init_kem, false),
            ("initiator_ephemeral", &init_edh, &init_ekem, false),
            ("responder_static", &resp_dh, &resp_kem, false),
            ("responder_ephemeral", &resp_edh, &resp_ekem, true),
        ] {
            let comma = if last { "" } else { "," };
            json.push_str(&format!(
                "    \"{}_dh_pub\": \"{}\",\n", name, hex(dh.public.as_slice())));
            json.push_str(&format!(
                "    \"{}_dh_priv\": \"{}\",\n", name, hex(dh.secret.as_slice())));
            json.push_str(&format!(
                "    \"{}_kem_pub\": \"{}\",\n", name, hex(kem.public.as_slice())));
            json.push_str(&format!(
                "    \"{}_kem_priv\": \"{}\"{}\n", name, hex(kem.secret.as_slice()), comma));
        }
        json.push_str("  },\n");
        json.push_str("  \"messages\": [\n");
        for (mi, (writer_is_i, pay, ct)) in transcript.messages.iter().enumerate() {
            let comma = if mi + 1 < transcript.messages.len() { "," } else { "" };
            let sender = if *writer_is_i { "initiator" } else { "responder" };
            json.push_str(&format!(
                "    {{\"index\": {}, \"sender\": \"{}\", \"payload\": \"{}\", \"ciphertext\": \"{}\"}}{}\n",
                mi, sender, b64(pay), b64(ct), comma));
        }
        json.push_str("  ],\n");
        json.push_str(&format!("  \"handshake_hash_initiator\": \"{}\",\n", hex(&transcript.hash)));
        json.push_str(&format!("  \"handshake_hash_responder\": \"{}\",\n", hex(&transcript.hash)));
        json.push_str("  \"transport\": [\n");
        for (ti, (sender_is_i, plain, ct)) in transcript.transport.iter().enumerate() {
            let comma = if ti + 1 < transcript.transport.len() { "," } else { "" };
            let sender = if *sender_is_i { "initiator" } else { "responder" };
            json.push_str(&format!(
                "    {{\"sender\": \"{}\", \"plaintext\": \"{}\", \"ciphertext\": \"{}\"}}{}\n",
                sender, b64(plain), b64(ct), comma));
        }
        json.push_str("  ]\n}\n");

        let file_name = format!("{}/{}.json", out_dir, def.name.to_lowercase());
        fs::write(&file_name, json).expect("write fixture");

        manifest.push_str(&format!(
            "    {{\"pattern\": \"{}\", \"seeds\": [\"0x{:016x}\", \"0x{:016x}\", \"0x{:016x}\", \"0x{:016x}\"]}}{}\n",
            def.name, seed_i, seed_r, seed_ei, seed_er,
            if idx + 1 < defs.len() { "," } else { "" }));
    }

    manifest.push_str("  ]\n}\n");
    fs::write(format!("{}/manifest.json", out_dir), manifest).expect("write manifest");

    println!("fixtures written to {}", out_dir);
}
