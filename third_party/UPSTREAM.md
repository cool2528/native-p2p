# Third-party dependency records

## libjuice

- Upstream repository: https://github.com/paullouisageneau/libjuice
- Release: v1.7.0
- Base commit: `5948a4162d37bc213d6051b67ee2876ccc5a99a6`
- Main library license: Mozilla Public License 2.0; full text: [libjuice/LICENSE](libjuice/LICENSE).
- The optional [libjuice/fuzzer/fuzzer.c](libjuice/fuzzer/fuzzer.c) has its own 0x34d copyright notice and LGPL-2.1-or-later header. It is not built by the default project.
- Original copyright statements remain in their source files.

NativeP2P maintains this dependency as vendored source, without a nested Git repository. The complete working source is versioned in the main project repository.

Project-maintained changes:

- A bounded callback interface for observing STUN mappings on the active ICE socket.
- Up to eight additional numeric STUN destinations per ICE agent.
- A relay-only policy enforced at the local candidate-pair creation boundary.
- A pre-gather per-agent PAC timeout (zero keeps the 39500 ms upstream default), without changing the connectivity-check retransmission schedule.
- Connection-locked ICE metadata snapshots: initial/triggered CHECK send attempts and errors, agent-wide Binding request authentication, transaction-matched CHECK response authentication, actual pair failures, effective PAC and first resolved HOST port. SERVER probes, TURN wrappers and consent/keepalive sends do not inflate the CHECK send counters. No addresses, credentials or packet content are included in this diagnostic API.
- Sensitive remote-description and Binding authentication log values are omitted.
- Negative socket errors are preserved through TURN permission/channel send helpers; CHECK attempt counters measure send operations, which can fail during TURN setup before an inner Binding request reaches the wire.
- Candidate and entry capacity adjustments for bounded predicted candidates.
- Darwin system CSPRNG support through `arc4random_buf`, without the weak random fallback on Apple platforms.

Related extension entry point: [../src/juice_ext.c](../src/juice_ext.c). Public extension header: [libjuice/include/juice/juice_ext.h](libjuice/include/juice/juice_ext.h).

## OpenSSL

OpenSSL3 is an external build/runtime dependency and is not vendored in this repository. Use a suitable development package when building. Runtime distribution must include the matching OpenSSL license and copyright notices.
