# Changelog

All notable changes to archive-nv are recorded here. The format is
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
with the pre-1.0 rule that a breaking change bumps the MINOR number.

## 0.2.0 — 2026-12-05

The manifest says `host_only = true`: the package allocates lists and strings on every call, so a project at the embedded tier that holds it is refused with one error (E4011) in place of the findings of the tier check on each function.  Nothing in the code changes.

The minor number moves because `arcguard.judge` now refuses some archives
0.1.2 extracted (a hard link that comes before the file it names, a link
target that climbs out of a name the archive has not made yet), and
because the fields of `ArcGuard` and `ArcPump` changed.

### Security

- A symbolic link's target is resolved one segment at a time against the
  tree the extraction has built, following the links it wrote, at most
  40 of them and 4096 segments.  A `..` is taken only after a directory
  the extraction made or the link's own new parent directories.  A
  target that leaves the root is refused.
- A hard link must name a regular file this extraction already wrote,
  resolved the same way, and its copy counts against `max_total_bytes`.
- A member below a file the extraction wrote, below a name that differs
  from a link it wrote only by case, or replacing a directory it wrote,
  is refused.
- A link's resolved target is checked on the disk for a link the
  extraction did not write, so nothing is written or copied through one.
- A name segment that ends in a dot or a space is refused.
- Modes are restored without the set-user-ID, set-group-ID and sticky
  bits.
- A zip whose members' data overlap is refused.  A zip's members are
  decoded one at a time, a member over `max_member_bytes` is judged by
  its declared size without being decoded, and the decoded total is
  checked before each member.  A listing decodes no member's data except
  a link target, which may be at most 4096 bytes.
- A tar inside a gzip, Zstandard or LZ4 stream is decoded a slice of its
  input at a time, and a call of the pump returns at most about 16 MiB of
  tar; the rest of the input waits for the next call or for `end_step`.
  Before, one call decoded all the input it was given, and 99 KB of
  `.tar.zst` held 9.4 GB in memory before the guard refused the member
  it declared.  The Zstandard decoder is set to no limit of its own, so
  the 1 GiB default of zstd-nv 0.2.0 does not refuse a larger archive the
  policy allows.

### Added

- `arcguard.link_destination`, where a link resolves to under a guard.
- `arcpump.pump_with`, a pump bounded by a policy's limits;
  `arcpump.names_only`, a pump for a listing; and `arcpump.end_step`,
  which hands out the members of a zip, and the rest of a tar's decoded
  input, one call at a time.
- `docs/security.md`.

### Changed

- `arcpump.names_only` no longer hands out a tar's member data.  A listing
  never used it.
- The guard keeps the tree in maps, so judging a member no longer takes
  time that grows with the members before it.
- tar-nv is taken at 0.1.2 or newer, the release that checks every
  number it takes from an archive.
- zstd-nv is taken at 0.2.0 or newer, the release that bounds what a
  frame may declare and a skippable frame may hold.

## 0.1.2 — 2026-11-30

### Fixed

- zstd-nv is taken at 0.1.2 or newer.  Its decoder kept its position behind after a raw or a run-length block, so a later block that matched into those bytes was refused as damaged or copied from the wrong place.  A `.tar.zst` written by zstd 1.5.7 at its default level is read.

## 0.1.1 — 2026-11-29

### Changed

- arcguard, arcmember, arcpump and arcread call `math.max`, `math.min` and `ascii.is_alpha` where each held a private `max_int` (three copies), `min_int` or `is_letter`.  No signature and no answer changes.
- The toolchain floor is 0.26.3, the release that has these calls.

## 0.1.0 — 2026-11-01

Every body is written. The signatures are the ones of 0.0.2, with the
additions and the decisions below. The dependencies are the releases with
bodies: tar-nv `^0.1.0`, zip-nv `^0.1.0`, flate-nv `^0.1.1`, zstd-nv `^0.1.0`
and lz4-nv `^0.1.0`.

### Added

- `arcpump`, an archive as a stream of members and their bytes with nothing
  performed: it decides the format from the first 512 bytes, undoes the outer
  codec of a tar, runs tar-nv's reader, and keeps a zip until its directory can
  be read. `arclist` and `arcread` are written on it.
- `arcpack`, the other direction: members and their bytes in, archive bytes out,
  one member at a time. `arcwrite` is written on it, so `build`,
  `create_file` and `write_to` make the same bytes.
- `arcguard.with_hardlinks`, `with_times`, `allows_hardlinks` and
  `restores_times`, which the policy fields had no function for.
- A test suite of 10 files at 100% line coverage of `src/`. One suite runs GNU
  tar, gzip, zstd and Info-ZIP both ways and compares trees with `diff -r`.
  Another builds, with Python's `tarfile` and `zipfile`, the archives the system
  tools refuse to write: names that climb out, absolute names, links that point
  out, a member under a link the extraction has just made, a link already on the
  disk, hard links out of the root, bombs, damaged and cut archives, and entry
  kinds that cannot be written.

### Changed

- `arcguard.permissive()` turns on symbolic links and hard links, as its comment
  said; `defaults()` writes none. A link whose target leaves the root is refused
  under both.
- The target of a symbolic link is read from the directory the link is in. A
  `..` that stays inside the root is allowed, and one that climbs out, an
  absolute target and an empty one are refused. A hard link's target is judged
  by the rules for a member name.
- Every rule the guard has, the limits included, is a refusal under a refusing
  policy and a skip under a skipping one. A refusal is the fault
  `ArcMemberRefused`, or `ArcUnwritableKind` for a device, a FIFO or a socket.
- A parent directory that is a symbolic link on the disk stops the member, which
  a guard that only remembers what this extraction made cannot see.
- A hard link is written as a copy of the member it names, which must have been
  extracted before it, because `std.fs` has no `link`.
- A directory's mode and time are applied once the extraction is over, so that
  the files written into it do not disturb them.
- `arcwrite.create_file` and `create_file_as` answer the number of members
  archived.
- A zip is written one entry at a time with its directory last, so `write_to`
  holds one file in memory and not the archive.
- `arcwalk.walk` fails with `ArcLimitExceeded` when a depth, size or entry limit
  is passed, and with `ArcRootUnusable` when the root is not a directory; it no
  longer stops silently. It archives a symbolic link as a link, which
  `std.fs.is_symlink` now makes possible, and sorts the whole list by the byte
  value of the name.
- `arcwrite.archived_mode` is 0644 for every file and 0755 for every directory
  unless `preserve` is on, as the interface said; an executable is not
  executable in a default archive.
- A tar is complete at its two zero blocks, and the bytes after them are read
  through the codec so that its checksum is verified.
- The test of the link escape wrote a symbolic link to `/etc` and expected the
  guard to write it, which contradicts the test of a link whose target leaves
  the root. The first now links to a directory inside the root.
- The README no longer says that `std.fs` has no `chmod`, `stat`, `symlink` or
  `readlink`; it has all of them.

This release requires novo 0.23.0 or later.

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
