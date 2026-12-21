# Schemas

The VBARE schemas of `multi-hash`, compiled with the `vbare` feature. The Rust side lives in `src/serde/vbare`.

The build script compiles each file `v<version>.bare` into one Rust module of `OUT_DIR`. The module of `multihash/v1.bare` is `multihash_v1`.

A sealed message is the schema version as a little-endian `u16` of two bytes, and then the BARE body. The versions of each type start at `v1.bare`. A released version file stays unchanged. A change of the type adds the next version file.

The schemas hold no nested type. No schema file holds a copy of a nested type.

The repository commits the schemas and not the generated code.

## multihash

The top-level type `Multihash` is one self-describing hash digest. The `codec` field is the BARE `uint` of the hash algorithm multicodec code. The `hash` field is the BARE `data` of the raw digest bytes.

| Item | Value |
| --- | --- |
| Folder | `multihash` |
| Versions | `v1.bare` |
| Use | The sealed bytes feed the hashes of multiformat values such as content identifiers and log entries. They are stored and sent. |
| Owner crate | `multi-hash` |
