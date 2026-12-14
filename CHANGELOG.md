# Changelog

All notable changes to this project will be documented in this file.

## [0.4.0] - 2026-12-14

This release rebuilds the **encoding layer**: one tag implementation, and every primitive type in its own module with
tests taken from the worked examples in ASHRAE 135-2024 Clause 20.2. It also adds full **CharacterString** charset
support, moves time handling from `chrono` to **`jiff`**, and trims the dependency tree. Several changes are breaking;
they are marked below.

### Added

- `encoding::tag` module with `Tag`, `TagClass`, `TagValue` and `ApplicationTagNumber`: a single implementation of
  BACnet tag encoding and decoding that the rest of the crate now uses (#75, thanks @petersimonsson)
- `CharacterString` and `CharacterSet` in `encoding`: all six character sets from Clause 20.2.9 (UTF-8, DBCS,
  JIS X 0208, UCS-4, UCS-2, ISO 8859-1). The raw octets are kept as received and converted on demand with `to_str` /
  `to_string_lossy`, so a decoded string re-encodes byte for byte in its original charset (#76, thanks
  @petersimonsson)
- `legacy-charsets` feature (opt-in): decodes DBCS code pages and JIS X 0208 through `encoding_rs` and `oem_cp` (#76)
- Per-type encoding modules `encoding::{integer, real, octet_string, bit_string, date_time, object_identifier}`. The
  functions are still re-exported from `encoding`, so existing imports keep working (#79, #82, #83, #84, #85, thanks
  @petersimonsson)
- `encode_context_signed` / `decode_context_signed` in `encoding` (#79)
- `BacnetDateTime::now_utc()`, the UTC counterpart of `BacnetDateTime::now()` (requires the `std` feature) (#81)
- CI now checks the no-std build for a bare-metal target (`thumbv7em-none-eabihf`) (#78)

### Changed

- **Breaking:** the `ApplicationTag` and `BACnetTag` enums and `encode_application_tag` / `decode_application_tag` /
  `decode_tag` were replaced by `encoding::tag::{Tag, ApplicationTagNumber}`. The crate root now re-exports
  `ApplicationTagNumber` instead of `ApplicationTag` (#75)
- **Breaking:** `encoding::advanced::context` was removed; use `encode_context_tag`, `decode_context_tag`,
  `encode_opening_tag` and `encode_closing_tag` directly from `encoding` (#75)
- **Breaking:** `decode_character_string` returns a `CharacterString` instead of a `String`, and
  `PropertyValue::CharacterString` now holds a `CharacterString` (#76)
- **Breaking:** `encoding::advanced::bitstring` was removed; `encode_bit_string` and `decode_bit_string` now live
  directly in `encoding` (#83)
- **Breaking:** `encode_date` returns `EncodingError::ValueOutOfRange` for years outside 1900-2154, except `255`
  (unspecified). Out-of-range years used to panic or encode a wrong year (#84)
- **Breaking:** the `async` feature was removed. It never gated any code, so nothing is lost, but
  `features = ["async"]` no longer resolves. Default features are now `std` and `serde` (#87, thanks
  @petersimonsson)
- Time handling moved from `chrono` 0.4 to `jiff` 1. `BacnetDateTime::now()` and
  `UtcTimeSynchronizationRequest::now()` behave as before; the dependency is still only pulled in by the `std`
  feature, so no-std builds are unaffected (#81)
- Stricter decoding: `decode_unsigned64` rejects an integer with no content octets, and `decode_double` reports a
  truncated buffer as `BufferUnderflow` instead of `InvalidLength` (#79, #82)
- Dependencies updated: `thiserror` 2.0, `socket2` 0.6, `if-addrs` 0.16, `jiff` 1.1, `criterion` 0.8 (#87)

### Fixed

- `decode_unsigned64` and `decode_signed64` panicked on an integer longer than 8 octets; they now return
  `InvalidLength` (#79)
- `encode_date` with an unspecified year (`255`) panicked in debug builds and encoded year 2047 in release builds.
  This also affected `BacnetDateTime::unspecified()` (#84)
- `WritePropertyRequest::decode` panicked with an out-of-bounds slice on a crafted content length, stopped at a nested
  closing tag that reused context tag 3, and misread an application-tagged Boolean TRUE as one content octet (#75)
- `decode_boolean` accepted illegal opening/closing tag bytes as a valid `false` (#75)
- `decode_property_value` captured the whole remaining buffer for a reserved application tag instead of only that
  tag's own bytes (#75)
- no-std: the remaining ungated `std::` paths reported in #77 were replaced by `core::`/`alloc::` equivalents, and the
  `no-std` feature now pulls in `libm` for the floating-point functions it needs (#78, thanks @petersimonsson)
- CI on Rust 1.100: fixed a new `clippy::needless_range_loop` failure in `CircularBuffer::items` and the `grcov`
  binary path for cargo's new build directory layout (#81)

### Removed

- Unused dependencies `tokio`, `async-trait`, `bytes`, `log`, `crc` and `hex`, and the redundant `homepage` field in
  `Cargo.toml` (#87)

## [0.3.2] - 2026-09-01

This release adds **COV notification** support and **router discovery**, consolidates the BVLL header implementation,
fixes the Who-Is broadcast framing, and restores the **no-std build**.

### Added

- **COV notifications** (#70, thanks @petersimonsson): full encoding *and*
  decoding for COV notification and subscription services:
  - `CovNotificationRequest::decode` and a new `CovNotificationProperty` type modelling `BACnetPropertyValue`, including
    the optional
    `propertyArrayIndex` and `priority` fields
  - `encode_context_boolean` / `decode_context_boolean` in `encoding`
  - `ConfirmedServiceChoice::ConfirmedCOVNotification` (service choice 1)
- **Router discovery and routed client requests** (#66): the client now sends Who-Is-Router-To-Network, collects
  `DiscoveredRouter` answers, learns each device's route from routed I-Am responses (`DeviceInfo::route`), and addresses
  confirmed requests through the right router via `BacnetTarget`
- `Ord`/`PartialOrd` for `ObjectIdentifier` and all `generate_custom_enum!`
  types, so they can be used as `BTreeMap`/`BTreeSet` keys (#72, thanks @petersimonsson)
- `rust-version = "1.88"` declared in `Cargo.toml`, making the MSRV official and visible to cargo; the CI MSRV check
  moved from 1.75 to 1.88 accordingly

### Changed

- `Apdu::Abort` now carries a typed `AbortReason` instead of a raw `u8` (#67, thanks @petersimonsson)
- **Breaking:** `SubscribeCovRequest::with_lifetime` takes an
  `issue_confirmed_notifications` parameter, and
  `CovNotificationRequest.list_of_values: Vec<PropertyValue>` was replaced by
  `properties: Vec<CovNotificationProperty>` (#70)

### Fixed

- `who_is`/`who_is_to` now send Who-Is as a global-broadcast NPDU (DNET
  `0xFFFF`, hop count 255) inside an Original-Broadcast-NPDU BVLC when the target is a broadcast address, matching YABE
  and the reference bacnet-stack; unicast targets get a plain local NPDU inside Original-Unicast-NPDU instead of the
  previous broadcast-BVLC/local-NPDU mix (#58)
- `BvlcFunction` in `datalink::bip` now matches ASHRAE 135 Annex J:
  `SecureBvll` moved from `0x0D` to its standard code `0x0C`, the nonstandard
  `ForwardedNpduFromDevice` variant was removed, and the missing `Result`
  (`0x00`) and `WriteBroadcastDistributionTable` (`0x01`) functions were added
- `SubscribeCovRequest::encode` used hand-rolled tag bytes that truncated the process identifier and lifetime to one
  byte (a 3600 s lifetime went out as 16 s) and mis-declared the boolean's tag length; it now uses the proper context
  encodings (#70)
- The no-std build (`cargo build --no-default-features`) compiles again — it had ~200 accumulated errors: missing
  `alloc` imports (`Vec`, `String`,
  `Box`, `vec!`, `format!`, `ToString`) across 18 modules, `std::` paths in code shared with no-std (now `core::`), the
  `generate_custom_enum!` macro emitting `std::fmt` impls, the std-only `util::statistics` module (uses
  `Instant`/`Arc`/`Mutex`) not being feature-gated, and `f64::powi`/`f64::log2`
  (std-only) used in retry backoff and frame-entropy calculations
- New `clippy::chunks_exact_to_as_chunks` lint (Rust 1.98) failing CI: UTF-16 and network-list decoding now use
  `as_chunks::<2>()` (needs Rust 1.88, hence the MSRV bump)

### Removed

- Removed the duplicate `BvllHeader`/`BvllFunction`/`BvllType` types from the
  `transport` module; the transport layer now reuses (and re-exports)
  `datalink::bip::{BvlcHeader, BvlcFunction}` so there is a single BVLL header implementation
- Removed a redundant local `read_objects_properties` helper from the
  `device_objects` example in favour of the client method of the same name (#61, thanks @amab8901)

## [0.3.1] - 2026-06-30

This release introduces a synchronous **client API** (`BacnetClient`),
device discovery plus typed read/write, and resolves a
security-audit advisory in the dependency tree.

### Added

- **Client API** (`src/client/`):
  - `BacnetClient` with a builder-based `ClientConfig` (host, port, timeout, retries)
    and a typed `ClientError` returned from every operation
  - `who_is()` / `who_is_to(target, low, high)` device discovery returning `Vec<DeviceInfo>`
  - `read_property()` returning all decoded `PropertyValue`s for the request
  - `write_property()` with optional priority (1–16) for commandable objects
  - `write_property_verified()` returning `WriteOutcome` (`Verified` /
    `NotEffective { read_back }`) confirms a write actually took effect by reading
    the value back, with a short retry loop to absorb device settling time
  - `InvokeIdAllocator` for transaction invoke-ID correlation
  - `timeout()` and `local_addr()` accessors
- `Client::new_with_local_addr` for binding a specific IPv4/IPv6 address and
  ephemeral port (replaces `new_with_local_port`)
- `AbortReason` enumeration (ASHRAE 135 `BACnetAbortReason`) surfaced through
  `ClientError::Abort`, with `Custom`/`Reserved` handling for vendor/reserved codes
- Human-readable decoding of BACnet error class/code pairs in client error messages
- New `read_write_property` example (discover → read → write/verify → relinquish)
  using the client API
- Client integration and device-discovery tests (`tests/client_confirmed.rs`,
  `tests/client_discovery.rs`)

### Changed

- `EngineeringUnits` ordering and documentation aligned with ANSI/ASHRAE
  Standard 135-2024; `micro-siemens` renamed to `microsiemens`
- `AbortReason` is now generated via `generate_custom_enum!` (auto `From`/`Display`
  and `Custom`/`Reserved` variants) instead of a hand-written impl; its `Display`
  output is now PascalCase, consistent with `RejectReason`
- `generate_custom_enum!` no longer emits a module-level `use serde::{...}`; it
  uses fully-qualified paths in its derives so the macro can be invoked more than
  once per module
- `BACNET_IP_PORT` moved into the `datalink::bip` module
- Examples migrated to the high-level client API where applicable; `whois_scan`
  reworked to use `BacnetClient`
- Object-identifier scanning now uses `decode_object_identifier` instead of manual
  byte slicing

### Fixed

- Socket receive loops now treat both `WouldBlock` and `TimedOut` as timeouts,
  fixing a cross-platform timeout bug on Windows (`WSAETIMEDOUT`)
- Clippy warnings resolved; conditional logic refactored to `if let` guards

### Removed

- Removed the unused optional `env_logger` dependency, which transitively pulled in
  the unmaintained `proc-macro-error2` crate (RUSTSEC-2026-0173) via `jiff` → `defmt`
- Removed the `advanced_device`, `comprehensive_whois_scan`, `debug_formatter`, and
  `debug_properties` examples and the per-folder example READMEs to streamline the
  example set

## [0.3.0] - 2026-04-13

### Breaking Changes

- `PropertyValue` enum consolidated into a single type in `property.rs`; duplicate in `client.rs` removed
- `PropertyValue::Unsigned` widened from `u32` to `u64`
- `PropertyValue::Signed` widened from `i32` to `i64`
- `PropertyValue::ObjectIdentifier` changed from `(u16, u32)` to `ObjectIdentifier`
- `PropertyReference::new()` takes `PropertyIdentifier` instead of raw `u32`
- `ReadPropertyResponse.property_value` changed from `Vec<u8>` to `Vec<PropertyValue>`
- `ObjectIdentifier.object_type` changed from `u16` to `ObjectType` enum
- `IAmRequest.segmentation_supported` changed to `Segmentation` enum
- `IAmRequest.vendor_identifier` changed to `u16`
- `NetworkLayerMessage::data` changed to `Option<Vec<u8>>`
- `Apdu::ComplexAck` service_choice changed to `ConfirmedServiceChoice`
- `Apdu::Error` now uses `ConfirmedServiceChoice`
- `Apdu::Reject` now uses `RejectReason`
- `ObjectInfo.units` changed from `Option<String>` to `Option<EngineeringUnits>`
- `encode_enumerated` and `encode_application_tag` are now infallible (no longer return `Result`)

### Added

- `generate_custom_enum!` macro for type-safe enums with Custom/Reserved variants
- `ObjectType` enum with full BACnet standard coverage (replaces raw `u16`)
- `PropertyIdentifier` enum with all standard property identifiers
- `EngineeringUnits` rewrite with `bacnet_name()` and `unit_symbol()` per variant (~120 units)
- `EventState`, `Reliability`, `RejectReason` — complete standard enumerations
- `ReadPropertyMultipleResponse`, `ReadAccessResult`, `PropertyResult` structs for RPM response decoding
- `BACnetTag` enum and `decode_tag()` for generic application/context tag decoding
- `encode_unsigned64`, `decode_unsigned64`, `encode_signed64`, `decode_signed64` for 64-bit integers
- `PropertyValue::Double(f64)` and `PropertyValue::OctetString(Vec<u8>)` variants
- `Display` impl for `PropertyValue` (behind `std` feature)
- `encode()`/`decode()` methods on `ReadPropertyMultipleRequest`, `ReadAccessSpecification`, `PropertyReference`,
  `ReadPropertyResponse`
- Serde support (behind `serde` feature) for `NetworkAddress`, `ObjectIdentifier`, `Segmentation`, `Polarity`,
  `PropertyValue`, and all `generate_custom_enum!` types
- `ProtocolServicesSupported` using `bitflags!` macro
- `TryFrom<u8>` for `BvlcFunction` and `NetworkMessageType`
- `TryFrom<u32>` for `Segmentation` and `Polarity`
- `Display` impl for `Segmentation`
- Helper functions `set_source()` and `set_destination()` on `Npdu`
- `NetworkAddress` now implements `Hash`

### Fixed

- `UnconfirmedServiceChoice` conversion from `u8` was incorrect
- `service_choice` was being double-converted in APDU handling
- `Apdu::Error` variant handling was broken
- Removed broken `bincode` dependency
- Pinned `crc` to `3.3.*` for MSRV compatibility

### Changed

- README updated with honest implementation status table and WIP notice
- CI: replaced `cargo install cargo-deny --locked` with `taiki-e/install-action@cargo-deny` (pre-built binary)
- ~450 lines of duplicate/broken unit mapping code removed from `property.rs`
- Duplicate property value decoding functions consolidated into `decode_property_value()`
- `decode_property_value()` now returns `Result` instead of `Option`

## [0.2.2] - 2025-10-02

