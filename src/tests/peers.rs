// VpnCloud - Peer-to-Peer VPN
// Copyright (C) 2015-2021  Dennis Schwerdel
// This software is licensed under GPL-3 or newer (see LICENSE.md)

use super::common::*;

#[test]
fn direct_connect() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn direct_connect_unencrypted() {
    let config = Config {
        crypto: CryptoConfig { algorithms: vec!["plain".to_string()], ..CryptoConfig::default() },
        ..Config::default()
    };
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn close_message_unencrypted() {
    // In unencrypted mode a close message is a lone 0xff byte on the wire.
    // It must remove the peer, not be treated as an init message (both
    // share the 0xff first byte).
    let config = Config {
        crypto: CryptoConfig { algorithms: vec!["plain".to_string()], ..CryptoConfig::default() },
        ..Config::default()
    };
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));

    sim.inject_message(node1, node2, vec![0xff]);
    sim.simulate_all_messages();
    assert!(!sim.is_connected(node2, node1));
}

#[test]
fn cross_connect() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);
    let node3 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.connect(node1, node3);
    sim.simulate_all_messages();

    sim.simulate_time(120);

    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
    assert!(sim.is_connected(node1, node3));
    assert!(sim.is_connected(node3, node1));
    assert!(sim.is_connected(node2, node3));
    assert!(sim.is_connected(node3, node2));
}

#[test]
fn connect_via_beacons() {
    let mut sim = TapSimulator::new();
    let beacon_path = "target/.vpncloud_test";
    let config1 = Config { beacon_store: Some(beacon_path.to_string()), ..Default::default() };
    let node1 = sim.add_node(false, &config1);
    let config2 = Config { beacon_load: Some(beacon_path.to_string()), ..Default::default() };
    let node2 = sim.add_node(false, &config2);

    sim.set_time(100);
    sim.trigger_node_housekeep(node1);
    sim.trigger_node_housekeep(node2);
    sim.simulate_all_messages();

    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn reconnect_after_timeout() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));

    sim.set_time(5000);
    sim.trigger_housekeep();
    assert!(!sim.is_connected(node1, node2));
    assert!(!sim.is_connected(node2, node1));

    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn reconnect_peer_group_fallback() {
    // A peer group dials its addresses in priority order and falls back to
    // the next address while no group address is connected
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    // First address has no node behind it, so the handshake runs into the
    // init timeout (~120 ticks) before the group rotates to the fallback
    sim.get_node(node1).add_reconnect_peer(format!("[::]:99,{}", node2));
    sim.simulate_time(200);

    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn reconnect_peer_group_prefers_first() {
    // While the first group address is connected the entry stays reset:
    // try_index never advances to the fallback
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);
    let node3 = sim.add_node(false, &config);

    sim.get_node(node1).add_reconnect_peer(format!("{},{}", node2, node3));
    sim.simulate_time(60);

    assert!(sim.is_connected(node1, node2));
    assert_eq!(usize::MAX, sim.get_node(node1).reconnect_peers[0].try_index);
}

#[test]
fn reconnect_peer_group_returns_to_primary() {
    // After falling back and then losing the fallback, rotation wraps back
    // to the preferred first address
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    // [::]:3 does not exist yet, so the group falls back to node2 after the
    // init timeout (~120 ticks)
    sim.get_node(node1).add_reconnect_peer(format!("[::]:3,{}", node2));
    sim.simulate_time(200);
    assert!(sim.is_connected(node1, node2));

    // The fallback dies; the primary comes online claiming [::]:3
    sim.remove_node(node2);
    let node3 = sim.add_node(false, &config);
    // node2 peer timeout (300 s) + dead-init timeout (120 s) + slack
    sim.simulate_time(700);

    assert!(!sim.is_connected(node1, node2));
    assert!(sim.is_connected(node1, node3));
    assert!(sim.is_connected(node3, node1));
}

#[test]
fn short_peer_timeout_housekeep() {
    // peer_timeout < 120 exercises the broadcast interval computation
    // (min_peer_timeout / 2 - 60) that panicked upstream (#384)
    let config = Config { peer_timeout: 20, ..Config::default() };
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_time(60);
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn peer_join_triggers_immediate_gossip() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);
    let node3 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert_eq!(0, sim.message_count());

    // A new peer joining must schedule a node info broadcast at the next
    // housekeep tick instead of waiting for the periodic interval.
    sim.connect(node1, node3);
    sim.simulate_all_messages();
    sim.trigger_node_housekeep(node1);
    assert!(sim.message_count() >= 2, "no immediate gossip after peer join");
}

#[test]
fn learned_addresses_expire() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();

    let learned: std::net::SocketAddr = "[2001:db8::99]:3210".parse().unwrap();
    sim.get_node(node1).learn_address(learned);

    // Freshly learned addresses survive re-detection
    sim.simulate_time(30);
    sim.set_time(31);
    sim.trigger_node_housekeep(node1);
    assert!(sim.get_node(node1).own_addresses().contains(&learned));

    // Stale entries expire and their removal is published like any change
    sim.set_time(661);
    sim.trigger_node_housekeep(node1);
    assert!(!sim.get_node(node1).own_addresses().contains(&learned));
    assert!(sim.message_count() >= 1, "expiry did not publish an update");
}

#[test]
fn republish_on_address_change() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));

    // Periodic re-detection without an actual change produces no traffic
    sim.simulate_time(30);
    sim.set_time(31);
    sim.trigger_node_housekeep(node1);
    assert_eq!(0, sim.message_count());

    // A changed local address is published to peers on the next check
    sim.get_node(node1).socket().set_address("[2001:db8::1]:3210".parse().unwrap());
    sim.set_time(61);
    sim.trigger_node_housekeep(node1);
    assert_eq!(1, sim.message_count());
}

#[test]
fn lost_init_ping() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.drop_message(); // drop init ping

    sim.simulate_time(120);
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn lost_init_pong() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_next_message(); // init ping
    sim.drop_message(); // drop init pong

    sim.simulate_time(120);
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn lost_init_peng() {
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_next_message(); // init ping
    sim.simulate_next_message(); // init pong
    sim.drop_message(); // drop init peng

    sim.simulate_time(120);
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
fn peer_exchange() {
    // node2 and node3 are never connected directly; they must discover
    // each other through the peer lists node1 sends in its node info
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);
    let node3 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.connect(node1, node3);
    sim.simulate_all_messages();
    sim.simulate_time(120);

    assert!(sim.is_connected(node2, node3));
    assert!(sim.is_connected(node3, node2));
}

#[test]
fn lost_peer_exchange() {
    // The peer lists are retransmitted periodically, so losing the first
    // exchange only delays discovery
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);
    let node3 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.connect(node1, node3);
    sim.simulate_all_messages();

    sim.trigger_housekeep();
    while sim.message_count() > 0 {
        sim.drop_message();
    }
    assert!(!sim.is_connected(node2, node3) || !sim.is_connected(node3, node2));

    sim.simulate_time(120);
    assert!(sim.is_connected(node2, node3));
    assert!(sim.is_connected(node3, node2));
}

#[test]
fn remove_dead_peers() {
    // node3 stops sending entirely; the live nodes must drop it while
    // keeping each other
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);
    let node3 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.connect(node1, node3);
    sim.simulate_all_messages();
    sim.simulate_time(120);
    assert!(sim.is_connected(node1, node3));

    // node3 dies; the live nodes must drop it while keeping each other
    sim.remove_node(node3);
    sim.simulate_time(500);
    assert!(!sim.is_connected(node1, node3));
    assert!(!sim.is_connected(node2, node3));
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}

#[test]
#[ignore = "requires simulator support for rebinding a node's socket address"]
fn update_primary_address() {
    // TODO Test
    unimplemented!()
}

#[test]
fn automatic_peer_timeout() {
    // With no traffic at all, a node must drop a peer once its configured
    // peer timeout has passed - without waiting for any external event
    let config = Config::default();
    let mut sim = TapSimulator::new();
    let node1 = sim.add_node(false, &config);
    let node2 = sim.add_node(false, &config);

    sim.connect(node1, node2);
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));

    sim.set_time(5000);
    // node1 housekeeps first and times node2 out; node2 still sees node1
    // until its own housekeep runs. The entries are dropped inside
    // housekeep, before the queued reconnect traffic is delivered.
    sim.trigger_node_housekeep(node1);
    assert!(!sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));

    sim.trigger_node_housekeep(node2);
    assert!(!sim.is_connected(node2, node1));

    // delivering the queued reconnect traffic re-establishes the link
    sim.simulate_all_messages();
    assert!(sim.is_connected(node1, node2));
    assert!(sim.is_connected(node2, node1));
}
