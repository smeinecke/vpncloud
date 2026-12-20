// Generates seed corpus files for the fuzz targets under fuzz/corpus/.

use std::{env, fs, str::FromStr, sync::Arc};

use ring::{
    aead::{AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305},
    signature::{Ed25519KeyPair, KeyPair},
};

use smallvec::smallvec;
use vpncloud::{
    crypto::{core::CryptoCore, init::InitState, Algorithms, Payload},
    gso::{check_frame, GsoMeta, GSO_META_LEN, GSO_TCPV4, VIRTIO_F_NEEDS_CSUM},
    messages::{NodeInfo, FEATURE_DATA_GSO},
    types::Range,
    util::MsgBuffer,
};

// Every generated GSO seed must pass the validator - a seed that the checked
// parser rejects would only fuzz the rejection surface instead of the deep
// split paths it is meant to reach.
fn write_gso_seed(out_dir: &str, name: &str, wire: &[u8]) {
    let meta = GsoMeta::read(wire).expect("seed must carry full metadata");
    check_frame(&meta, &wire[GSO_META_LEN..], true).unwrap_or_else(|e| panic!("seed {} rejected: {}", name, e));
    fs::write(format!("{}/{}", out_dir, name), wire).unwrap();
}

fn mk_info() -> NodeInfo {
    NodeInfo {
        node_id: [3; 16],
        peers: smallvec![],
        claims: smallvec![
            Range::from_str("10.0.0.0/8").unwrap(),
            Range::from_str("fd00::/64").unwrap()
        ],
        peer_timeout: Some(300),
        addrs: smallvec!["1.2.3.4:3210".parse().unwrap()],
        features: 0,
    }
}

// Deterministic key pair shared with fuzz/fuzz_targets/init_msg.rs so that
// seeded init messages carry a signature from a trusted key.
const SEED_PKCS8: &[u8] = &[48,81,2,1,1,48,5,6,3,43,101,112,4,34,4,32,188,109,245,165,127,101,157,47,155,219,44,133,230,161,24,52,215,144,197,74,71,13,239,64,179,83,225,24,69,25,235,99,129,33,0,44,59,72,78,167,190,83,51,105,29,1,108,133,37,69,47,14,127,150,193,166,15,17,11,150,229,126,134,88,86,239,212,];

fn main() {
    let out_dir = env::args().nth(1).expect("usage: gen_seeds <dir>");
    fs::create_dir_all(&out_dir).expect("failed to create dir");

    let pkcs8 = SEED_PKCS8;
    let key_pair = Arc::new(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap());
    let trusted = Arc::new([{
        let mut pk = [0; 32];
        pk.clone_from_slice(key_pair.public_key().as_ref());
        pk
    }]);
    let algorithms = Algorithms {
        algorithm_speeds: smallvec![(&AES_128_GCM, 600.0), (&AES_256_GCM, 500.0), (&CHACHA20_POLY1305, 400.0)],
        allow_unencrypted: true,
    };

    let mut state_a = InitState::new([1; 16], mk_info(), key_pair.clone(), trusted.clone(), algorithms.clone());
    let mut state_b = InitState::new([2; 16], mk_info(), key_pair, trusted, algorithms);

    let mut out = MsgBuffer::new(100);
    state_a.send_ping(&mut out).unwrap();
    fs::write(format!("{}/init_ping", out_dir), out.message()).unwrap();

    state_b.handle_init(&mut out).unwrap();
    fs::write(format!("{}/init_pong", out_dir), out.message()).unwrap();

    state_a.handle_init(&mut out).unwrap();
    fs::write(format!("{}/init_peng", out_dir), out.message()).unwrap();

    // Encrypted payload between the now-established peers
    let mut core = CryptoCore::new(
        ring::aead::LessSafeKey::new(ring::aead::UnboundKey::new(&AES_128_GCM, &[7u8; 16]).unwrap()),
        false,
    );
    out.buffer()[..16].copy_from_slice(b"\x01\x02\x03hello world\x00\x00");
    out.set_length(16);
    core.encrypt(&mut out).unwrap();
    fs::write(format!("{}/decrypt_msg", out_dir), out.message()).unwrap();

    // NodeInfo wire format
    let mut msg = MsgBuffer::new(100);
    mk_info().write_to(&mut msg).unwrap();
    fs::write(format!("{}/node_info", out_dir), msg.message()).unwrap();

    // NodeInfo advertising the DATA_GSO feature (part 6)
    let mut msg = MsgBuffer::new(100);
    NodeInfo { features: FEATURE_DATA_GSO, ..mk_info() }.write_to(&mut msg).unwrap();
    fs::write(format!("{}/node_info_features", out_dir), msg.message()).unwrap();

    // DATA_GSO wire payload: metadata prefix + a TCPv4 superframe of two
    // 500-byte segments carrying a valid NEEDS_CSUM pseudo-header seed.
    let gso_size = 500usize;
    let frame_len = 40 + 2 * gso_size;
    let mut frame = vec![0u8; frame_len];
    frame[0] = 0x45;
    frame[2..4].copy_from_slice(&(frame_len as u16).to_be_bytes());
    frame[6] = 0x40; // DF
    frame[8] = 64;
    frame[9] = 6;
    frame[12..16].copy_from_slice(&[10, 0, 0, 1]);
    frame[16..20].copy_from_slice(&[10, 0, 0, 2]);
    frame[20 + 12] = 0x50;
    let mut sum: u32 = [10, 0, 0, 1, 10, 0, 0, 2]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    sum += 6 + (frame_len - 20) as u32;
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    frame[20 + 16..20 + 18].copy_from_slice(&(sum as u16).to_be_bytes());
    let meta = GsoMeta {
        flags: VIRTIO_F_NEEDS_CSUM,
        gso_type: GSO_TCPV4,
        hdr_len: 40,
        gso_size: gso_size as u16,
        csum_start: 20,
        csum_offset: 16,
    };
    let mut wire = vec![0u8; 10];
    meta.write(&mut wire);
    wire.extend_from_slice(&frame);
    write_gso_seed(&out_dir, "gso_frame", &wire);

    // UDP_L4 superframe of two segments with a valid pseudo-header seed.
    let udp_len = 28 + 2 * gso_size;
    let mut uframe = vec![0u8; udp_len];
    uframe[0] = 0x45;
    uframe[2..4].copy_from_slice(&(udp_len as u16).to_be_bytes());
    uframe[6] = 0x40; // DF
    uframe[8] = 64;
    uframe[9] = 17;
    uframe[12..16].copy_from_slice(&[10, 0, 0, 1]);
    uframe[16..20].copy_from_slice(&[10, 0, 0, 2]);
    uframe[24..26].copy_from_slice(&((udp_len - 20) as u16).to_be_bytes());
    let mut sum: u32 = [10, 0, 0, 1, 10, 0, 0, 2]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    sum += 17 + (udp_len - 20) as u32;
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    uframe[26..28].copy_from_slice(&(sum as u16).to_be_bytes());
    let umeta = GsoMeta {
        flags: VIRTIO_F_NEEDS_CSUM,
        gso_type: vpncloud::gso::GSO_UDP_L4,
        hdr_len: 28,
        gso_size: gso_size as u16,
        csum_start: 20,
        csum_offset: 6,
    };
    let mut wire = vec![0u8; 10];
    umeta.write(&mut wire);
    wire.extend_from_slice(&uframe);
    write_gso_seed(&out_dir, "gso_frame_udp", &wire);

    // TCPv6 superframe of two segments with a valid pseudo-header seed.
    let v6_len = 60 + 2 * gso_size;
    let mut v6frame = vec![0u8; v6_len];
    v6frame[0] = 0x60;
    v6frame[4..6].copy_from_slice(&((v6_len - 40) as u16).to_be_bytes());
    v6frame[6] = 6;
    v6frame[7] = 64;
    v6frame[8..24].copy_from_slice(&[0xfd; 16]);
    v6frame[24..40].copy_from_slice(&[0xfc; 16]);
    v6frame[40 + 12] = 0x50;
    let mut sum: u32 = [0xfdu8; 16]
        .iter()
        .chain([0xfcu8; 16].iter())
        .copied()
        .collect::<Vec<u8>>()
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    sum += 6 + (v6_len - 40) as u32;
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    v6frame[40 + 16..40 + 18].copy_from_slice(&(sum as u16).to_be_bytes());
    let v6meta = GsoMeta {
        flags: VIRTIO_F_NEEDS_CSUM,
        gso_type: vpncloud::gso::GSO_TCPV6,
        hdr_len: 60,
        gso_size: gso_size as u16,
        csum_start: 40,
        csum_offset: 16,
    };
    let mut wire = vec![0u8; 10];
    v6meta.write(&mut wire);
    wire.extend_from_slice(&v6frame);
    write_gso_seed(&out_dir, "gso_frame_v6", &wire);

    // Boundary frame: one full segment plus a single payload byte, the
    // shortest valid two-segment superframe.
    let blen = 40 + gso_size + 1;
    let mut bframe = vec![0u8; blen];
    bframe[0] = 0x45;
    bframe[2..4].copy_from_slice(&(blen as u16).to_be_bytes());
    bframe[6] = 0x40;
    bframe[8] = 64;
    bframe[9] = 6;
    bframe[12..16].copy_from_slice(&[10, 0, 0, 1]);
    bframe[16..20].copy_from_slice(&[10, 0, 0, 2]);
    bframe[20 + 12] = 0x50;
    let mut sum: u32 = [10, 0, 0, 1, 10, 0, 0, 2]
        .chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]) as u32)
        .sum();
    sum += 6 + (blen - 20) as u32;
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    bframe[20 + 16..20 + 18].copy_from_slice(&(sum as u16).to_be_bytes());
    let mut wire = vec![0u8; 10];
    meta.write(&mut wire);
    wire.extend_from_slice(&bframe);
    write_gso_seed(&out_dir, "gso_frame_boundary", &wire);
}
