# Changelog

All notable changes to archive-nv are recorded here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with the pre-1.0 rule that a breaking change bumps the MINOR number.

## 0.0.2 — 2026-09-12

### Changed — The README is rewritten in plain technical-writer prose; no signature changed.

## 0.0.1 — 2026-09-12

The **interface**: every signature and every effect row, and no bodies.
`stability = "draft"`, and the release is recorded `implemented = false`.

### Added

- `arcguard` — `ArcPolicy`, `ArcVerdict`, `ArcGuard`; `judge`, the one
  function that produces a destination path; `defaults`, `permissive`
  and the six `with_*` builders; `name_is_safe`, `destination`,
  `normalise`, `depth_of`; the verdict readers and `fault_of`.
- `arcfmt` — `ArcContainer`, `ArcCodec`, `ArcFormat`; `format`,
  `format_name`, `extension_for`; `sniff`, `of_extension`, `detect`,
  `extension_disagrees`, `magic_length`; `codec_is_available`,
  `available_codecs`, `codec_package`; `is_streamable`.
- `arcmember` — `ArcKind`, `ArcMember`; the four constructors,
  `with_mode`, `with_mtime`, the nine accessors, `has_data`,
  `is_writable`; and the four mappings onto tar-nv's and zip-nv's own
  entry types.
- `arclist` — `ArcListing`; `list_file`, `list_bytes`, `list_from`;
  `count`, `members`, `format_of`, `total_size`, `archive_size`,
  `member_named`; `judged`, `rejected`, `is_acceptable`;
  `estimated_reads`.
- `arcread` — `ArcReport`; `extract_file`, `extract_file_with`,
  `extract_bytes`, `extract_from`; `read_member`, `read_member_bytes`;
  the report readers and `render_report`.
- `arcwalk` — `ArcWalkOptions`; `walk`, `walk_excluding`,
  `count_entries`; `sorted`, `member_name`; the builders and readers.
- `arcwrite` — `ArcOptions`; `create_file`, `create_file_as`,
  `create_from_members`, `build`, `write_to`; `archived_name`,
  `archived_mode`, `archived_mtime`, `would_store`; the builders and
  readers.
- `arcerr` — `ArcFault` with the member in every variant,
  `impl Error for ArcFault`, and the three-way split
  `is_archive_fault` / `is_disk_fault` / `is_policy_fault`.

### Known

- **`ArcGuard` is a value that remembers, and that is the whole
  design.** The four textual rules are the easy half; the half that
  matters is that a member named `a/b` is safe by all four and is an
  escape when an earlier member of the same archive wrote `a` as a link.
  A stateless checker cannot refuse it, so the guard carries what the
  extraction has created.
- **No path is built anywhere but `judge`.** An extractor with two ways
  of producing a destination has one of them wrong.
- **`std.fs` has no `chmod`, no `stat`, no `symlink` and no
  `readlink`.** So `arcwalk` cannot tell a symbolic link from its
  target and FOLLOWS every one (the depth bound is what stops a cycle),
  and `restore_modes`, `restore_times` and `preserve` have nothing to
  call. The interface is written as though the primitives existed
  because the signature is the design, and the gap is reported upstream
  against the toolchain rather than worked around here.
- **brotli-nv is not on the registry**, so `ArcBrotli` is recognised and
  `ArcCodecUnavailable` from the header, before a byte of member data is
  read — parquet-nv's answer for SNAPPY. `codec_is_available` is a
  function so the build changes the answer rather than a comment.
- **A zip is buffered in both directions**, because its index is at the
  end. `arcfmt.is_streamable` says so as a value.
- **Reproducible by default**: byte-value ordering, no times, normalised
  modes. `preserve` turns all three off together, because an archive
  that kept the times and normalised the modes is reproducible in
  neither direction.
- **No rollback.** A failed extraction leaves what it wrote and the
  report says so; this package does not delete, and a half-written
  extraction that deleted the wrong tree would be worse.
- **tar-nv has no `path_of` for a `TarHeader`** — `fits_ustar` takes a
  `Str` — so a caller holding a header cannot read back the path it put
  in. Not a blocker here; worth a row in tar-nv's next release.
