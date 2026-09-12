# archive-nv

Creating and extracting tar and zip archives **on the filesystem**, for
novo-lang. The formats themselves belong to
[tar-nv](https://novo-lang.org/packages/tar-nv) and
[zip-nv](https://novo-lang.org/packages/zip-nv), and the compression to
[flate-nv](https://novo-lang.org/packages/flate-nv),
[zstd-nv](https://novo-lang.org/packages/zstd-nv) and
[lz4-nv](https://novo-lang.org/packages/lz4-nv). What this package adds is the
disk, and the disk is where the dangerous part is.

**Status: NOT IMPLEMENTED — interface only.** Every function is declared with
its full signature, but every body is a `todo()` that panics when called. The
package is published so its design can be reviewed and depended on before it is
implemented. Version 0.1.0 will be the first working release.

## What extraction has to get right

An archive contains a list of member names, and those names come from whoever
made the archive. An extractor joins each name onto a destination directory and
writes there.

That is the whole vulnerability. `/etc/passwd` is a legal tar member name.
`../../etc/passwd` is a legal zip entry name. An extractor that joins either
onto its destination writes outside it. The zip version has a name — "zip slip"
— and the tar version has a number: CVE-2007-4559, which is Python's
`tarfile.extractall` writing outside its destination, reported in 2007 and still
being found in software in 2022.

There is also a version of it that no check on the *name* can catch. A member
called `a/b` is safe by every textual rule. But if an **earlier member of the
same archive** created `a` as a symbolic link pointing at `/etc`, then writing
`a/b` writes `/etc/b`, and nothing about the name `a/b` says so.

This package's answer is that every destination path is decided by one function
that performs no input or output, and that remembers what the extraction has
already created.

## Install

```
novo pkg add archive-nv
```

## Example

```novo ignore
use arcread
use arclist
use arcguard

fn main() [io, fs]
    // Look before you unpack: the whole refusal set, in one pass,
    // before a directory is created.
    match arclist.list_file("upload.tar.gz")
        Err(f) => println(f.message())
        Ok(l)  =>
            for v in arclist.rejected(l, "/srv/unpack", arcguard.defaults())
                println(arcguard.verdict_reason(v))

    match arcread.extract_file("upload.tar.gz", "/srv/unpack")
        Err(f) => println(f.message())
        Ok(r)  => println(arcread.render_report(r))
```

Build and test with:

```
novo pkg build
novo test
```

Today `novo test` fails on purpose: every assertion reaches
`not implemented: archive-nv.<module>.<fn>`.

## What the package contains

| Module | Contents | Effects |
| --- | --- | --- |
| `arcguard` | The decision: the policy, the guard, and the verdict for one member. | none |
| `arcfmt` | Which container, which codec, how to detect them, and whether this build can provide them. | none |
| `arcmember` | One description of an archive member that both containers map onto, and the conversions in both directions. | none |
| `arcerr` | `ArcFault`, with the member named in every variant, and the three questions that sort its causes. | none |
| `arclist` | What is in an archive, without unpacking it, and what a guard would say about it. | none, `[fs]`, or the caller's stream |
| `arcread` | Extraction, and the report it produces. | none, `[fs]`, or the caller's stream plus `[fs]` |
| `arcwalk` | What goes into an archive, and in what order. | none or `[fs]` |
| `arcwrite` | Creation. | none, `[fs]`, or the caller's stream plus `[fs]` |

138 public items: 8 structs, 5 enums, 125 functions, and one `Error`
implementation. Of the 125 functions, 21 touch the disk, three take a caller's
stream, and the other 101 perform nothing.

This package adds no format arithmetic of its own. Nothing here opens a socket,
reads the environment or consults a clock.

## How to choose an entry point

**Listing: `arclist.list_file`, `.list_bytes` or `.list_from`.** They answer the
members, the format, and the total size without unpacking anything.
`arclist.rejected` runs the guard over a listing so a caller can see every
refusal in one pass, before a directory is created.

**Extracting: `arcread.extract_file` or `.extract_file_with`** for an archive on
disk, `.extract_bytes` for one in memory, and `.extract_from` for one arriving
over a stream. `arcread.read_member` pulls one named member out without
extracting the rest.

**Creating: `arcwrite.create_file`** from a directory, `.create_from_members`
from a list you built, `.build` to get the archive as bytes, or `.write_to` to
send it to a stream.

**Judging a name on its own: `arcguard.name_is_safe`.** See the warning under
"The rule a name cannot carry".

## The guard

```novo
pub fn judge(g: ArcGuard, m: ArcMember) -> (ArcGuard, ArcVerdict) []

pub enum ArcVerdict
    ArcWrite(path: Str)
    ArcSkip(reason: Str, member: Str)
    ArcRefuse(reason: Str, member: Str)
```

The extractor calls `judge` for every member and constructs a destination path
no other way. That is the property that matters: a library with two
path-building code paths has one of them wrong, and the wrong one is never the
one the tests cover.

Because `judge` performs nothing, the whole rule set is
`tests/arcguard_tests.nv`: a table of names people have actually put in
archives, asserted with no root on disk and nothing written.

### The four rules about the name

1. **An absolute member name is refused.** Windows drive letters and UNC paths
   count.
2. **A `..` segment is refused, not stripped.** Stripping turns
   `../../etc/passwd` into `etc/passwd` and writes a file the archive did not
   describe.
3. **A name that normalises outside the root is refused**, which catches
   `a/b/../../../etc/passwd`, a name that a segment-by-segment check reads as
   safe.
4. **An empty name, `.`, `..`, and a name containing a NUL are refused.**

`arcguard.normalise` collapses separators and `.` segments and deliberately
leaves `..` alone, because resolving it here is exactly the mistake: `a/../b`
resolves to `b`, a file the archive did not describe.

### The rule a name cannot carry

`ArcGuard` is a value that **remembers**: which directories this extraction
created, and which members it wrote as links. `judge` takes one and answers a
new one, and a member whose parent this extraction turned into a link is
`ArcRefuse`, naming the link.

That is why this is a guard rather than a predicate, and it is the single
decision the package is arranged around.

`arcguard.name_is_safe` is the textual half on its own, published because a
caller validating a name before it has an archive wants it. **It cannot see this
rule**, and its documentation says so.

### Skip and refuse are different answers

A backup tool restoring a thousand files wants to skip the device nodes and hear
about them afterwards. A package manager unpacking a dependency wants the first
bad member to be fatal. `ArcPolicy` chooses, with `arcguard.with_refuse`.

**The default policy writes no links at all**, which is the safest answer to the
escape: not creating the mechanism. `arcguard.permissive()` turns links on and
still refuses an absolute name, a `..` segment, and a link whose target leaves
the root. Those are not policy; they are what a root means.

`ArcPolicy` also carries limits — the largest member, the largest total, the
most members — and switches for restoring modes and for overwriting.

## The rules a user needs

1. **A zip is buffered in both directions, and a tar is not.** A zip's index is
   at the end: there is no way to know what its first entry is called until the
   whole archive has arrived, and no way to write its central directory until
   every entry's offset is known. `arcfmt.is_streamable` is that fact as a
   value, so a caller who cannot afford the memory picks a tar.
2. **`arcread.extract_from` is what makes a network download need no temporary
   file.** A `.tar.gz` is decompressed and written member by member as it
   arrives, and the archive is never on disk at all.
   `arcwrite.write_to` is the other direction.
3. **There is no rollback.** A failed extraction leaves what it wrote, and
   `arcread.stopped_early` says so. A caller that needs atomicity extracts into
   a temporary directory and renames.
4. **Archives are reproducible by default**, through three decisions together.
   `arcwalk.sorted` orders by byte value, so member order does not depend on a
   filesystem's inode layout. Times are not carried unless the caller asks, so a
   checkout made twice produces the same bytes. Modes are normalised to 0644 and
   0755 unless the caller asks, because a umask is a property of the machine and
   not of the tree. `arcwrite.with_preserve` turns all three off in one place,
   for the backup case where the metadata *is* the data.
5. **A codec this build cannot provide is refused from the header**, before a
   byte of member data is read. `arcfmt.codec_is_available` is a function rather
   than a constant, so a build that gains a dependency changes the answer rather
   than a comment beside it, and `arcfmt.codec_package` names the package that
   would fix it. `ArcBrotli` is recognised by extension and by magic number and
   answered as `ArcCodecUnavailable(ArcBrotli)`; this package does not depend on
   [brotli-nv](https://novo-lang.org/packages/brotli-nv).
6. **`arcfmt.extension_disagrees` exists because a file's name and its first
   bytes can disagree.** `arcfmt.detect` takes both.

The faults are `ArcNotAnArchive(offset)`, `ArcCorrupt(member, offset)`,
`ArcTruncated(member)`, `ArcCodecUnavailable(codec)`,
`ArcMemberRefused(member, reason)`, `ArcLimitExceeded(limit_name, limit,
found)`, `ArcDiskFailed(path)`, `ArcRootUnusable(path)`,
`ArcUnwritableKind(member, kind_name)` and `ArcNoSuchFormat(description)`.
`arcerr.is_archive_fault`, `.is_disk_fault` and `.is_policy_fault` sort them
into the archive being wrong, the machine being wrong, and the caller's own
policy having spoken.

## What this package needs from the standard library

`std.fs` today has no `chmod`, no `stat`, no `symlink` and no `readlink`. Three
consequences follow, and each is a limit of the implementation rather than of
the design.

- `fs.is_file` answers true for a symbolic link to a file, and `fs.is_dir`
  answers true for a link to a directory, so `arcwalk.walk` **follows** every
  link. A tree containing a link to its own parent walks until the depth bound
  stops it. `arcwalk.with_max_depth` is that bound, and it is a bound rather
  than a fix.
- `arcguard`'s mode and time restoration have nothing to call.
- `arcwrite` cannot read a file's real mode, so `with_preserve` preserves
  nothing today.

The interface is written as though the primitives existed, because the signature
*is* the design and changing it later would break every consumer. What is
missing is `fs.is_symlink`, `fs.read_link`, `fs.symlink`, `fs.file_mode`,
`fs.set_file_mode` and `fs.file_mtime`, and each is reported against the
toolchain rather than worked around here.

## What is not included

- **Rollback.** See rule 3.
- **7z, rar, cpio, ar and xz.** Two containers and four codecs.
- **Encryption**, of either container. A zip whose entries are encrypted is
  refused; this package does not decrypt.
- **Globbing.** `arcwalk.walk_excluding` takes a named predicate. A caller that
  wants patterns composes this package with glob-nv.
- **Deletion.** This package never removes anything.

## Related packages

| Package | What it supplies |
| --- | --- |
| [tar-nv](https://novo-lang.org/packages/tar-nv) | The tar format. `arcread` drives its event reader — `reader`, `feed`, `finish` — so each member is written as its bytes arrive and nothing bigger than a chunk is held. `arclist` uses `tarread.list`. `arcwrite` drives `tarwrite`, with headers from `tarheader` and `tarheader.fits_ustar` deciding when PAX records are needed. The long-name and extended-header forms are resolved inside tar-nv, so this package carries none of that. |
| [zip-nv](https://novo-lang.org/packages/zip-nv) | The zip format. `arcread` uses `zipdir.find_end` and `parse_directory`, then `zipread.local_header_range`, `parse_local`, `check_local`, `data_range` and `decode_entry`. `zipread.read_forwards` is the fallback when a zip arrives over a stream. `arcwrite` drives `zipwrite`. `zipentry.is_safe_name` is a second opinion beside the guard here, not a substitute: it cannot see the link escape either. |
| [flate-nv](https://novo-lang.org/packages/flate-nv) | gzip, through `inflate` and `deflate`. Its `crc32_of` is the checksum zip entries carry, so this package needs no separate CRC dependency. |
| [zstd-nv](https://novo-lang.org/packages/zstd-nv) | `.tar.zst`. |
| [lz4-nv](https://novo-lang.org/packages/lz4-nv) | `.tar.lz4`. |

## The reference implementation

Rust's [tar](https://docs.rs/tar) crate's `Archive::unpack` for the extraction
shape, and its `unpack_in` for the root-containment rule this package turned
into a value. Python's
[`shutil.make_archive`](https://docs.python.org/3/library/shutil.html) and
`tarfile.extractall` for the interface a person expects, including
CVE-2007-4559. The
[zip slip](https://security.snyk.io/research/zip-slip-vulnerability) advisory
supplied most of `tests/arcguard_tests.nv`'s corpus. GNU tar's manual for the
ordering and permission conventions.

## Implementation status

Every body is a `todo()`.

| Module | Surface | Implemented |
| --- | --- | --- |
| `arcerr` | 1 enum, 5 functions, `impl Error for ArcFault` | no |
| `arcfmt` | 2 enums, 1 struct, 16 functions | no |
| `arcguard` | 2 structs, 1 enum, 27 functions | no |
| `arcmember` | 1 enum, 1 struct, 21 functions | no |
| `arclist` | 1 struct, 13 functions | no |
| `arcread` | 1 struct, 13 functions | no |
| `arcwalk` | 1 struct, 12 functions | no |
| `arcwrite` | 1 struct, 18 functions | no |

## Licence

Apache-2.0. See `LICENSE`.
