# archive-nv

Creating and extracting tar and zip archives **on the filesystem**, for
novo-lang. The formats themselves belong to
[tar-nv](https://novo-lang.org/packages/tar-nv) and
[zip-nv](https://novo-lang.org/packages/zip-nv), and the compression to
[flate-nv](https://novo-lang.org/packages/flate-nv),
[zstd-nv](https://novo-lang.org/packages/zstd-nv) and
[lz4-nv](https://novo-lang.org/packages/lz4-nv). What this package adds is the
disk, and the disk is where the dangerous part is.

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
that performs no input or output, and that remembers the tree the extraction has
built. Every link target is resolved against that tree one step at a time before
the link is written. `docs/security.md` lists the input the package takes, the
limits on it, and the assessment it has had.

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
| `arcpump` | An archive as a stream of members and their bytes: format detection, the outer codec, tar-nv's reader, and a zip kept until its directory can be read and then handed out one member at a time. `arclist` and `arcread` are written on it. | none |
| `arcpack` | The same in the other direction: members and their bytes in, archive bytes out, one member at a time. `arcwrite` is written on it. | none |

163 public items: 10 structs, 6 enums, 147 functions, and one `Error`
implementation. Of the 147 functions, 13 touch the disk, three take a caller's
stream (two of the three also touch the disk), and the other 133 perform
nothing.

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

```novo ignore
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

### The rules about the name

1. **An absolute member name is refused.** Windows drive letters, UNC paths and
   backslashes count.
2. **A `..` segment is refused, not stripped.** Stripping turns
   `../../etc/passwd` into `etc/passwd` and writes a file the archive did not
   describe.
3. **An empty name, `.`, a name containing a NUL, and a segment that ends in a
   dot or a space are refused.** Windows drops a trailing dot or space, so the
   name on the disk would differ from the name that was judged.
4. **Depth and the length of a segment are limited** by the policy: 64 segments
   and 255 bytes by default.

`arcguard.normalise` collapses separators and `.` segments and deliberately
leaves `..` alone, because resolving it here is exactly the mistake: `a/../b`
resolves to `b`, a file the archive did not describe.

### The rules a name cannot carry

`ArcGuard` is a value that **remembers the tree this extraction has built**:
every directory, file and link it wrote. `judge` takes one and answers a new
one.

- **A member whose path passes through a link or a file this extraction wrote
  is refused**, naming it. A name that differs from such a link's only by case
  is refused too, since a file system that folds case makes them one name.
- **A member that would replace a directory this extraction wrote is
  refused**, whatever it is.
- **A symbolic link's target is resolved one segment at a time** against the
  tree. A link met on the way is followed, at most 40 of them. A `..` is taken
  only after a directory this extraction made or one of the link's own new
  parent directories, because any other name could still become a link later
  in the archive. A target that leaves the root is refused.
- **A hard link's target is resolved the same way and must be a regular file
  this extraction already wrote.** Its bytes count against the total.

Judging a member costs time in proportion to its own segments and the links it
meets, so a large archive is judged in time that grows with its length.

`arcguard.name_is_safe` is the textual half on its own, published because a
caller validating a name before it has an archive wants it. **It cannot see
these rules**, and its documentation says so.

### Skip and refuse are different answers

A backup tool restoring a thousand files wants to skip the device nodes and hear
about them afterwards. A package manager unpacking a dependency wants the first
bad member to be fatal. `ArcPolicy` chooses, with `arcguard.with_refuse`.

**The default policy writes no links at all**, which is the safest answer to the
escape: not creating the mechanism. `arcguard.permissive()` turns links on and
still holds every rule above. Those are not policy; they are what a root means.

`ArcPolicy` also carries limits and switches for restoring modes and times and
for overwriting. `arcguard.with_limits` sets the limits; -1 turns one off.

| Limit | `defaults()` | `permissive()` |
| --- | --- | --- |
| One member's bytes | 1 GiB | none |
| All members' bytes, hard-link copies included | 8 GiB | none |
| Members | 100 000 | none |
| Segments in a name | 64 | none |
| Bytes in a segment | 255 | none |

A zip member larger than the member limit is judged by its declared size before
its data is decoded, and a zip's members are decoded one at a time, so the
memory a zip takes beyond the archive itself is one member.

### What each policy accepts

The default policy accepts no case that any of GNU tar, bsdtar or Python's
`tarfile` data filter refuses by default, as their manuals describe them. Where they differ, it takes the
strictest answer, and in several cases it is stricter than all three.

| Member | GNU tar | bsdtar | Python `data` filter | `defaults()` | `permissive()` |
| --- | --- | --- | --- | --- | --- |
| Absolute name, drive letter | strips the prefix | strips the prefix | strips `/`, refuses what is still absolute | refused | refused |
| A `..` segment | skipped | skipped | refused if it leaves the destination | refused | refused |
| Backslash, NUL, trailing dot or space | written | written | written | refused | refused |
| Symbolic link | written | written | written if its target stays inside | not written | written if its target, resolved through the links written so far, stays inside |
| A member below a link the archive wrote | written through a link whose target is relative and has no `..`; refused through any other | refused | refused if it leaves the destination | no links are written | refused |
| A member below a link already on the disk | written | refused | refused if it leaves the destination | refused | refused |
| Hard link | linked, after a leading `/` or `..` is removed | written unless the name has `..` | written if its target stays inside | not written | a copy of a regular file this extraction wrote |
| Device, FIFO | made | made | refused | refused | refused |
| Set-user-ID, set-group-ID, sticky | restored when run as root | restored with `-p` | cleared | modes not restored | cleared |
| A name that differs from a written link only by case | not checked | not checked | not checked | no links are written | refused |
| A directory replaced by another kind | replaced | replaced | replaced | refused | refused |

## The rules a user needs

1. **A zip is buffered when it is read, and a tar is not.** A zip's index is
   at the end: there is no way to know what its first entry is called until the
   whole archive has arrived. Its members are then decoded one at a time, and a
   zip whose members' data overlap is refused. `arcfmt.is_streamable` is that fact as a value,
   so a caller who cannot afford the memory picks a tar. Writing a zip holds
   one file at a time, because an entry is compressed whole before its header
   can say how long it is.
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
7. **Skipping and refusing cover every rule the guard has**, the limits
   included. A refusal is an error, and the report of a skipping extraction
   names each member it dropped and why.
8. **The first bad member is fatal under the default policy, and nothing after
   it is read.** A member the pipeline cannot read past, a tar entry of a kind
   tar-nv does not follow, stops a skipping extraction too, and
   `arcread.stopped_early` says so.
9. **A tar is complete at its two zero blocks, and the codec's own check is
   still made.** The bytes after them are read through the codec, so a
   `.tar.gz` with a damaged trailer is a fault and not a success.
10. **`create_file` answers how many members it archived.** The same number is
    in `arclist.count` of the result.
11. **The walk sorts the whole list by the byte value of the name**, so
    `a.txt` comes before `a/b`. Directory members come before what is in them
    because a name sorts before the names it is a prefix of.
12. **Modes are normalised to 0644 for a file and 0755 for a directory**, so an
    executable in the tree is not executable in the archive unless
    `arcwrite.with_preserve` is on.

The faults are `ArcNotAnArchive(offset)`, `ArcCorrupt(member, offset)`,
`ArcTruncated(member)`, `ArcCodecUnavailable(codec)`,
`ArcMemberRefused(member, reason)`, `ArcLimitExceeded(limit_name, limit,
found)`, `ArcDiskFailed(path)`, `ArcRootUnusable(path)`,
`ArcUnwritableKind(member, kind_name)` and `ArcNoSuchFormat(description)`.
`arcerr.is_archive_fault`, `.is_disk_fault` and `.is_policy_fault` sort them
into the archive being wrong, the machine being wrong, and the caller's own
policy having spoken.

## What the disk layer does

Every call that touches the disk is a call of `std.fs`, so the package's
effect rows stay `[fs]` and the caller's stream.

- **A file is written with `fs.write` and then `fs.append`** for each chunk
  that arrives, so nothing larger than a chunk is held. An archive on disk is
  read through a read-only mapping and handed to the pipeline in 256 KiB
  pieces.
- **A symbolic link is detected with `fs.is_symlink` and written with
  `fs.symlink`.** The walk archives a link as a link and does not follow it
  unless `ArcWalkOptions.follow_symlinks` is set; `max_depth` bounds a walk
  that does follow one.
- **Before a member is written, every directory above it is checked with
  `fs.is_symlink`.** The guard knows the links this extraction made. This check
  catches the link that was already on the disk, which no archive and no guard
  could know about. A link's resolved target is checked the same way, so
  nothing is written or copied through a link on the disk.
- **A hard link is written as a copy of the regular file it names**, which this
  extraction must have written before it. `std.fs` has no `link`.
- **Modes and times are restored with `fs.set_file_mode` and
  `fs.set_file_mtime`** only when the policy asks. A directory's are applied
  once the extraction is over, last created first, so the files written into
  it do not disturb them.
- **A normal member is written with the default permissions of the process**;
  the mode the archive carries is applied only by `with_modes`, and then
  without its set-user-ID, set-group-ID and sticky bits.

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
| [tar-nv](https://novo-lang.org/packages/tar-nv) | The tar format. `arcpump` drives its event reader — `reader`, `feed`, `finish` — so each member is written as its bytes arrive and nothing bigger than a chunk is held. `arcpack` drives `tarwrite`, with headers from `tarheader`; the writer emits PAX records when a field does not fit USTAR. The long-name and extended-header forms are resolved inside tar-nv, so this package carries none of that. |
| [zip-nv](https://novo-lang.org/packages/zip-nv) | The zip format. `arcpump` uses `zipread.open`, then `parse_local`, `data_range` and `decode_entry` for each entry the directory lists. `arcpack` drives `zipwrite`, handing it each entry whole. `zipentry.is_safe_name` is a second opinion beside the guard here, not a substitute: it cannot see the link escape either. |
| [flate-nv](https://novo-lang.org/packages/flate-nv) | gzip, through `inflate` and `deflate`, and the deflate of a zip entry. Its `crc32_of` is the checksum zip entries carry, so this package needs no separate CRC dependency. |
| [zstd-nv](https://novo-lang.org/packages/zstd-nv) | `.tar.zst`, through `zstddec` and `zstdenc`. |
| [lz4-nv](https://novo-lang.org/packages/lz4-nv) | `.tar.lz4`, through `lz4read` and `lz4write`. |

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

The test suite runs GNU tar, gzip, zstd and Info-ZIP: trees they archive are
extracted by this package, trees this package archives are listed, tested and
extracted by them, and `diff -r` compares the results. Python's `tarfile` and
`zipfile` write the archives the system tools refuse to: names that climb out,
links that point out, links the extraction has just made, entry kinds that
cannot be written. A machine without the tools skips the tests that need
them.

## Licence

Apache-2.0. See `LICENSE`.
