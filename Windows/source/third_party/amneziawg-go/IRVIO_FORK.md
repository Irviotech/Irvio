# Local AWG fork provenance

Source: Go module cache `github.com/amnezia-vpn/amneziawg-go/v3@v3.1.20260828`.
Imported on 2026-11-04 without modifying upstream device/crypto code. Upstream license files are retained.
The RFC names commit `b5928efb6ca19f0153958460c3d141f04abc5c2e`; correspondence to the module must be independently verified before claiming commit-level conformance.

Initial additions: `bse/wire.go` and `bse/wire_test.go`. The standalone codec is not yet called by device send/receive. Local module replacement does not enable BSE on any production peer.

Subsequent fork change: `device/send.go` normalizes transport padding after a blocked TUN Read, using `device/irvio_padding.go`. This fixes stale startup S4; a deterministic first-read barrier test with/without HP fails against the original source and passes with the fix. This is a local change, not a claim that upstream includes it.

The envelope parser returns borrowed slices; lifecycle snapshots must copy validated bodies or hold immutable ownership before input-buffer reuse. Unknown optional records are returned for bounded dispatch and must never generate state, responses or UsefulRx. Future known critical features require an explicit immutable receive-admission gate before any record effects; this initial parser accepts only the base critical types.

Keypair lifecycle now optionally owns BSE capabilities, publishes local state before index visibility, activates on transport readiness, supersedes on rotation and retires on deletion. Receive admission and first-announcement claims are serialized with Keypairs transitions. The production configuration and wire send/receive hooks remain unfinished. An upstream pool-test diagnostic now prints atomic.Load() instead of copying the atomic object, allowing the current toolchain's vet check to pass without changing pool behavior.

RoutineSequentialReceiver now dispatches BSE-configured keys after AEAD/replay into bounded parsing, reassembly and per-IP AllowedIPs validation. A lazy Device-owned reassembler shares limits across peers and assigns non-wrapping peer/generation IDs. Retirement is serialized with receive processing and drops generation state; Device.Close joins its expiry worker. Real UDP receive tests inject prepared BSE plaintext into the normal staged sender; production mode selection, full send packetization and budgeting remain incomplete.

The staged BSE sender now invokes the per-key packetizer before allocating counters, preserves the selected key, sends BSE-framed keepalives and bypasses legacy trailing padding. Retirement gates cover encryption and final UDP send. Real UDP tests now enter through normal ChannelTUN IP input. Budget/service/path gates and product configuration are still unfinished; this is not a compliant release protocol yet.

NewDeviceConfigured installs initial UAPI and optional required-BSE configuration before starting workers/TUN event handling, preventing automatic TUN Up from racing configuration. ConfigureBSE requires HP, a shared budget and valid bounds, rejects live overwrite and applies to future peers. Legacy NewDevice uses the same constructor without a startup profile. The product adapter has not yet enabled this API.

The IRVIO adapter now accepts explicit experimental BSE startup profiles; runtime defaults remain legacy. Budget-gated Noise and pure transport services have separate bounded pending slots per peer (64KiB/256 datagrams each, 500ms deadline). Final retries re-admit all bytes/services and retain the same handshake/key generation. Stop, key invalidation, rekey and expiry prevent stale submits. Useful IP traffic never enters these pending slots; this is not the data shaping scheduler or a substitute for Q accounting.
