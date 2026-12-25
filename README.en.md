<h1><img src="assets/brand/veil-header.svg" width="100%" alt="Veil"></h1>

[Русский](README.md) · **English**　 / 　[Download Preview](https://veil.erez.pro/#download) · [Run locally](docs/development.md#local-setup) · [Architecture](docs/architecture.md#architecture-at-a-glance) · [Security](SECURITY.md#english)

**Veil is an end-to-end encrypted messenger with a server you can run yourself.**
Rust handles the protocol and local storage. The gateway runs on Go.
The desktop client uses Tauri and SolidJS. The Android preview supports direct messages.

> **Preview.** Message and storage formats can still change. Veil has yet to
> undergo an independent cryptographic audit. Check the [release files](https://github.com/NaveLIL/veil/releases),
> checksums and signing status before installing.

## What the server can see

In **Direct**, devices establish a session using X3DH and advance message keys
with the Double Ratchet. In **Circle** and text rooms within a **Space**, each
sender key is tied to a specific group membership. Removing a member pauses
sending until clients rotate keys and distribute them to the remaining devices.

| Data | On the device | On the Veil node |
| --- | --- | --- |
| Chat | Plaintext and session state | Ciphertext, recipients, size and delivery times |
| File | Content key, filename and media type | Encrypted chunks, wrapped key, size, file ID, uploader, upload times and link to a message |
| Search | In-memory index | No history queries reach the node |

The node can link an [upload](veil-server/migrations/007_uploads.sql) to a
sender and conversation through the [attachment record](veil-server/migrations/010_message_attachments.sql).
The [wrapping key](veil-client/src/attachments.rs) travels inside the end-to-end encrypted message.

The operator can see network addresses and who communicates with whom.
Recipients can keep what they read. Removing someone protects future messages.
It cannot erase copies they already have.

[Trust boundaries](docs/architecture.md#architecture-at-a-glance) · [Protocol decisions](docs/adr/) · [Report a vulnerability privately](https://github.com/NaveLIL/veil/security/advisories/new)

## How the client and server verify a membership change

Who can approve a new group membership? The **previous** membership policy
decides. The [shared test vector](test-vectors/membership/v1.json) contains two
consecutive epochs, their hashes and signatures. Rust and Go independently
compute both hashes and verify who signed the transition.

Run these commands from the repository root with Rust and Go installed.
No account or database is required.

~~~sh
cargo test --locked -p veil-crypto --lib shared_go_rust_membership_epoch_v1_vector_is_frozen
go -C veil-server test -count=1 -v -run '^TestCrossLanguageMembershipEpochV1Vector$' ./internal/membership
~~~

Each command should run one test. The [Rust test suite](veil-crypto/src/membership.rs)
also checks that too few signatures or a mismatched predecessor hash cause
rejection. The [Go test](veil-server/internal/membership/fixture_test.go) reads
the same fixture.

## Code map

| Task | Source |
| --- | --- |
| Follow a message | [Direct session](veil-client/src/direct_v2.rs) · [Events](veil-client/src/connection.rs) · [Gateway](veil-server/internal/gateway/) |
| Check the protocol | [Cryptography](veil-crypto/src/) · [Protobuf](veil-proto/) · [Test vectors](test-vectors/) |
| Inspect device storage | [SQLCipher](veil-store/) · [Search](veil-search/) · [File transfers](veil-uploads/) |
| Build a client | [Desktop](veil-desktop/) · [Android](veil-mobile/) · [UniFFI](veil-ffi/) |
| Run a node | [Local setup](docs/development.md#local-setup) · [Deployment and backups](deploy/README.md) |

## Development

[![Security Audit](https://github.com/NaveLIL/veil/actions/workflows/security.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/security.yml)
[![Rust CI](https://github.com/NaveLIL/veil/actions/workflows/rust.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/rust.yml)
[![Go CI](https://github.com/NaveLIL/veil/actions/workflows/go.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/go.yml)
[![Desktop UI CI](https://github.com/NaveLIL/veil/actions/workflows/desktop-ui.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/desktop-ui.yml)
[![Mobile CI](https://github.com/NaveLIL/veil/actions/workflows/mobile.yml/badge.svg?branch=master)](https://github.com/NaveLIL/veil/actions/workflows/mobile.yml)

[Documentation](docs/README.md) · [Contributing](CONTRIBUTING.md#english) · [Support](SUPPORT.md#english-summary) · [Releases](https://github.com/NaveLIL/veil/releases) · [Roadmap](INTEGRATION_ROADMAP.md)

Maintained by [NaveLIL](https://github.com/NaveLIL) under [AGPL-3.0-or-later](LICENSE).
See the [licensing guide](LICENSING.md), [third-party notices](THIRD_PARTY_NOTICES.md)
and [trademark policy](TRADEMARKS.md).
