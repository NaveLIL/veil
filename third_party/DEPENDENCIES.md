# Rust dependency maintenance

The workspace uses local patches when the current parent release still
requires a retired crate. Each directory comes from the published crates.io
archive below. The SHA-256 values match the registry entries in the lockfiles
at `12373e2` and `d0c25b6`. The files in this tree include the library
sources, normalized manifests and relevant licenses. Packaging metadata,
standalone lockfiles, artwork and unrelated tool configuration are omitted.
Line endings and trailing spaces are normalized.

| Parent archive | SHA-256 |
| --- | --- |
| `askama_derive-0.13.1.crate` | `d661e0f57be36a5c14c48f78d09011e67e0cb618f269cca9f2fd8d15b68c46ac` |
| `core-models-0.0.7.crate` | `ee3344d349528f449816cfa85e558c439bdca5a6d8a738cfb21e69f0b2b1952f` |
| `keyring-3.6.3.crate` | `eebcc3aff044e5944a8fbaf69eb277d11986064cba30c468730e8b9909fb551c` |
| `tauri-plugin-single-instance-2.4.3.crate` | `b3214becf9ef5783c0ae99a3bb25adf5353a7a16ebf53e74b909e29205735c6c` |

## Changes and removal conditions

* UniFFI uses Askama for binding generation. The derive macro now reads its
  configuration with `toml` 1.1 instead of `basic-toml` (RUSTSEC-2026-0374).
  The unused private `ResultIter` helper is omitted. Remove this patch when
  UniFFI's template engine no longer pulls that parser.
  Verify the generated Kotlin bindings against the checked-in version.
* `libcrux-intrinsics` references `core-models` under `cfg(hax)`. Its manifest
  now uses the same `hax-lib` 0.4 line already used by that parent. This
  removes the older procedural macro dependency on `proc-macro-error2`
  (RUSTSEC-2026-0173). The Veil build does not enable `cfg(hax)`. This
  change covers dependency resolution and does not establish a new proof
  for the upstream project. Drop it when the parent graph uses maintained
  macros. The archive declares Apache-2.0. The license text is included here.
* `keyring` keeps the Windows native backend and synchronous Secret Service
  backend. The manifest requests Rust encryption for the optional asynchronous
  backend only when that backend is enabled. This keeps its unused zbus 4
  dependency out of the lockfile. Veil enables `crypto-rust` on keyring
  **and** its synchronous backend. Both are required to select encrypted
  sessions. CI checks both features. Remove the patch when upstream can
  resolve this configuration without the retired dependency. Test existing
  keychain entries before changing stores.
* The Linux single-instance plugin uses zbus 6 and its runtime bridge for
  registration, activation and release. The D-Bus interface and callback
  arguments remain unchanged. Remove the patch when the Tauri plugin ships
  zbus 6 support. Keep the notification backend on a compatible release.
  These two paths previously pulled in versions 3 and 4 of `zbus_names`,
  versions 4 and 5 of `zvariant` and their derive macros
  (RUSTSEC-2026-0370, RUSTSEC-2026-0371, RUSTSEC-2026-0372).

The direct `chrono` dependency (RUSTSEC-2026-0543) was replaced by `time`.
The Direct history tests cover accepted UTC precision, invalid timestamps,
and preservation of sub-millisecond ordering.

On dependency updates, review each patched parent against its latest release,
check the full target graph with `cargo tree --target all --locked`, and run
`cargo audit --deny warnings` followed by `node scripts/audit-vendored-crates.mjs`.
Cargo Audit skips path dependencies. The second check reads the resolved
packages from Cargo metadata and queries the same advisory database using
their upstream registry names and versions. It also fails if an expected
package is missing. Only the verified source hash of the tested lru backport
permits its one existing advisory exception in the upstream check.

Keep the existing [lru](lru-0.16.4/UPSTREAM.md)
and [Wayland](wayland-scanner-0.31.10/UPSTREAM.md) patches under their own
removal criteria.
