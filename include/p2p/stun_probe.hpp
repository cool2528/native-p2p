#pragma once
#include "p2p/util.hpp"
namespace p2p {
// Standalone UDP Binding test. No peer, room, PSK or signaling connection.
int run_stun_probe(const Args &arguments);
} // namespace p2p
