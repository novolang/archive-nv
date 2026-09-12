# archive-nv

**Status: NOT IMPLEMENTED — interface only.**

Every public function below is published with its signature and its
effect row, and every body is `todo()`.  Installing this package works;
calling it panics with `not implemented`.

## What this is

Tar and zip **on the filesystem**, for novo-lang.  The formats
themselves belong to tar-nv and zip-nv and the compression belongs to
flate-nv, zstd-nv and lz4-nv; what this package adds is the disk — and
the disk is where the whole CVE class lives.

- `arcguard` — the load-bearing one: every destination path, decided by
  a `[]` function.
- `arcfmt` — which container, which codec, and whether this build can
  provide it.
- `arcmember` — one description both containers map onto.
- `arclist` — what is in there, without unpacking it.
- `arcread` — extraction.
- `arcwalk` — what goes into an archive, and in what order.
- `arcwrite` — creation.
- `arcerr` — `ArcFault`, with the member in every variant.

```
novo pkg add archive-nv
novo pkg build
novo test
```

## The one example that will work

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

## The load-bearing interface: `ArcGuard`

```novo ignore
pub fn judge(g: ArcGuard, m: ArcMember) -> (ArcGuard, ArcVerdict) []

pub enum ArcVerdict
    ArcWrite(path: Str)
    ArcSkip(reason: Str, member: Str)
    ArcRefuse(reason: Str, member: Str)
```

Reading tar and zip is arithmetic that tar-nv and zip-nv already do.
What archive-nv adds is the write, so the decision *where does this
member go, and does it go anywhere at all* is pulled out of the write
loop and made a value.  `[]` throughout.  The extractor calls `judge`
for every member and constructs a path **no other way** — which is the
property that matters, because a library with two path-building code
paths has one of them wrong, and the wrong one is never the one the
tests cover.

And because it performs nothing, the whole rule set is
`tests/arcguard_tests.nv`: a table of names people have actually put in
archives, asserted with no root on disk and nothing written.

### The four textual rules, which are the easy half

1. **An absolute member name is refused.**  `/etc/passwd` in a tar is
   legal tar.  Windows drive letters and UNC paths count.
2. **A `..` segment is refused, not stripped.**  Stripping turns
   `../../etc/passwd` into `etc/passwd` and writes a file the archive
   did not describe.
3. **A name that normalises outside the root is refused**, which catches
   `a/b/../../../etc/passwd` that a segment-by-segment check reads as
   safe.
4. **Empty, `.`, `..` and a name with a NUL in it are refused.**

`arcguard.normalise` collapses separators and `.` segments and
deliberately **leaves `..` alone**, because resolving it here is exactly
the mistake: `a/../b` resolves to `b`, a file the archive did not
describe.

### And the rule a textual check cannot see

A member named `a/b` is safe by all four rules.  If an **earlier member
of the same archive** created `a` as a symbolic link to `/etc`, then
writing `a/b` writes `/etc/b` — and nothing about the name `a/b` says
so.  This is the real tar escape, and a stateless checker cannot refuse
it.

So `ArcGuard` is a value that **remembers**: which directories this
extraction created, and which members it wrote as links.  `judge` takes
one and answers a new one, and a member whose parent this extraction
made into a link is `ArcRefuse` naming the link.  That is why this is a
guard and not a predicate, and it is the single decision the whole
package is arranged around.

`arcguard.name_is_safe` is the textual half on its own, published
because a caller validating a name before it has an archive wants it —
and its documentation says outright that it cannot see this.

**Skip and refuse are different answers, and the policy chooses.**  A
backup tool restoring a thousand files wants to skip the device nodes
and hear about them afterwards; a package manager unpacking a dependency
wants the first bad member to be fatal.  A library that picked for them
is a library one of them works around.

**The default policy writes no links at all**, which is the safest
answer to the escape: not creating the mechanism.  `permissive()` turns
that on and *still* refuses an absolute name, a `..`, and a link whose
target leaves the root — those are not policy, they are what the root
means.

## Exactly which tar-nv and zip-nv calls this composes

The point of naming them: their READMEs' claims are checked against a
consumer rather than asserted.

**Reading a tar** — `tarread.reader()`, then `tarread.feed(r, chunk)` in
a loop over `TarHeaderSeen` / `TarDataSeen` / `TarEntryDone` /
`TarArchiveDone`, then `tarread.finish(r)`.  The event shape is what
lets `arcread.extract_from` write each member as its bytes arrive and
never hold more than a chunk — a forty-gigabyte backup is not an API
problem here because tar-nv already decided it was not.  `tarread.list`
is `arclist`'s whole tar path.  The long-name, `L`/`K` and pax forms are
resolved *inside* tar-nv, which is why archive-nv carries none of that
logic.

**Writing a tar** — `tarwrite.writer(PaxFormat)`,
`tarwrite.write_header`, `tarwrite.write_data`, `tarwrite.end_entry`,
`tarwrite.finish`.  Headers come from `tarheader.header` /
`directory` / `symlink` plus `with_mode`, `with_mtime`, `with_owner`.
`tarheader.fits_ustar` is what decides whether pax records are needed.

**Reading a zip** — `zipdir.max_tail()` and `zipdir.find_end(tail,
offset)`, then `zipdir.parse_directory`, then per entry
`zipread.local_header_range`, `zipread.parse_local`,
`zipread.check_local`, `zipread.data_range` and
`zipread.decode_entry`.  `zipread.open` is the whole-buffer shortcut;
`zipread.read_forwards` is what `arclist.list_from` falls back to when a
zip arrives over a stream and there is no tail to seek to.

**Writing a zip** — `zipwrite.writer()`, `zipwrite.add_stored` /
`add_deflated` / `add_directory`, `zipwrite.finish`.
`zipentry.is_safe_name` is a second opinion beside `arcguard`, not a
substitute for it: it cannot see the link escape either.

**Compression** — `inflate.inflater(GzipWrapped)` / `inflate.feed` /
`inflate.finish` and `deflate`'s writer for gzip; zstd-nv's `zstddec`
and lz4-nv's `lz4frame` for the other two.  `flate.crc32_of` is the CRC
zip entries carry, so archive-nv takes no separate crc-nv dependency.

**What the composition found.**  `tarheader` has no accessor for a
header's own path — `fits_ustar` takes a `Str` and there is no
`path_of(h)` — so a caller holding a `TarHeader` cannot read back what
it put in.  Not a blocker here (archive-nv builds headers and does not
read them) and worth a row in tar-nv's next release.

## Brotli is recognised and not available

`brotli-nv` is staged as an interface and is **not on the registry**
(checked 2026-09-12), so `ArcBrotli` is a codec this package knows about
and cannot decode.  Recognising it is better than leaving the variant
out: a `.tar.br` answers `ArcCodecUnavailable(ArcBrotli)` **from the
header, before a byte of member data is read**, rather than
`ArcNotAnArchive` from somewhere in the middle.  `codec_is_available` is
a function rather than a constant, so a build that gains the dependency
changes the answer rather than the comment beside it, and
`codec_package` names `brotli-nv` in the refusal so a reader knows what
would fix it.  This is parquet-nv's answer for SNAPPY, applied here.

## Streaming, and where it stops

`arcread.extract_from<S: Read[e]>` is `[e, fs]` — whatever the caller's
stream costs, plus the disk.  **This is the function that makes a
network body need no temporary file**: a `.tar.gz` download is
decompressed and written member by member as it arrives, and the archive
is never on the disk at all.  `arcwrite.write_to<W: Write[e]>` is the
other direction: a forty-gigabyte tree uploaded to an object store is
never on the disk twice.

**A zip is buffered**, both ways, and the functions say so rather than
pretending.  Its index is at the END: there is no way to know what a
zip's first entry is called until the whole thing has arrived, and no
way to write its central directory until every entry's offset is known.
`arcfmt.is_streamable` is that fact as a value, so a caller who cannot
afford the memory picks a tar.

## Reproducible by default

Three decisions together, not one:

- `arcwalk.sorted` orders by **byte value**, so the member order does
  not depend on a filesystem's inode layout;
- times are **not** carried unless the caller asks, so a checkout made
  twice produces the same bytes;
- modes are normalised to 0644 and 0755 unless the caller asks, because
  a umask is a property of the machine and not of the tree.

Two machines with identical trees then produce archives that hash the
same, which is what makes a build cache work.  `ArcOptions.preserve`
turns all three off in one place, for the backup case where the metadata
*is* the data.  It lines up with tar-nv's own decision that a `core`
package has no clock and so defaults its mtime to zero.

## What the standard library cannot do yet

`std.fs` has **no `chmod`, no `stat`, no `symlink` and no `readlink`**.
Concretely:

- `fs.is_file` answers `true` for a symbolic link to a file and
  `fs.is_dir` answers `true` for a link to a directory, so
  `arcwalk.walk` **follows** every link and a tree with a link to its own
  parent walks until the depth bound stops it.  `ArcWalkOptions.max_depth`
  is that bound, and it is a bound rather than a fix.
- `ArcPolicy.restore_modes` and `restore_times` have nothing to call.
- `arcwrite` cannot read a file's real mode, so `preserve` preserves
  nothing today.

The interface is written as though the primitives existed, because the
signature *is* the design and changing it later would break every
consumer.  What is missing is `fs.is_symlink`, `fs.read_link`,
`fs.symlink`, `fs.file_mode`, `fs.set_file_mode` and `fs.file_mtime`.
Each is reported upstream against the toolchain rather than worked
around here.

## The layer, and why

`host`, and `[fs]` is almost the whole of it.  Nothing here opens a
socket, reads the environment or consults a clock.  The
effect-polymorphic functions carry `[e, fs]`: whatever the caller's
stream costs, plus the disk.

The whole of the safety logic — `arcguard` and `arcfmt` — is `[]`, which
is not a technicality: a rule that decides whether a path may be written
must be testable against a table of malicious names with no disk
anywhere near it, and that is what `tests/arcguard_tests.nv` is.

Five dependencies, all `core`: tar-nv, zip-nv, flate-nv, zstd-nv,
lz4-nv.  archive-nv adds **no format arithmetic of its own**.

## What it does not do

- **No rollback.**  A failed extraction leaves what it wrote, and
  `ArcReport.stopped_early` says so.  Undoing an extraction means
  deleting a tree, this package does not delete, and a half-written
  extraction that then deleted the wrong tree would be worse than the
  half-written extraction.  A caller that needs atomicity extracts into a
  tempdir-nv directory and renames.
- **No 7z, no rar, no cpio, no ar, no xz.**  Two containers and four
  codecs.
- **No encryption**, of either container.  A zip's `is_encrypted` entry
  is `ArcCodecUnavailable`-shaped territory and the honest answer is
  that this package does not decrypt.
- **No globbing.**  `arcwalk.walk_excluding` takes a named predicate;
  glob-nv exists and a caller that wants patterns composes the two.

## The reference implementation

Rust's [tar](https://docs.rs/tar) crate's `Archive::unpack` for the
extraction shape, and its own `unpack_in` for the root-containment rule
this package turned into a value.  Python's
[`shutil.make_archive`](https://docs.python.org/3/library/shutil.html)
and `tarfile.extractall` for the API a person expects — including
CVE-2007-4559, which is `extractall` writing outside its destination and
is the reason `arcguard` exists.  The [Zip
Slip](https://security.snyk.io/research/zip-slip-vulnerability) advisory
supplied most of `tests/arcguard_tests.nv`'s corpus.  GNU tar's manual
for the ordering and permission conventions.

## Status

Every body is `todo()`.  The interface is **138 `pub` items across eight
modules** — 8 structs, 5 enums and 125 functions, plus one `impl Error`:

| module | surface | rows |
| --- | --- | --- |
| `arcerr` | 1 enum, 5 functions, `impl Error for ArcFault` | `[]` |
| `arcfmt` | 2 enums, 1 struct, 16 functions | `[]` |
| `arcguard` | 2 structs, 1 enum, 27 functions | `[]` |
| `arcmember` | 1 enum, 1 struct, 21 functions | `[]` |
| `arclist` | 1 struct, 13 functions | `[]`, `[fs]`, `[e]` |
| `arcread` | 1 struct, 13 functions | `[]`, `[fs]`, `[e, fs]` |
| `arcwalk` | 1 struct, 12 functions | `[]`, `[fs]` |
| `arcwrite` | 1 struct, 18 functions | `[]`, `[fs]`, `[e, fs]` |

The four modules that decide anything are entirely `[]`.  Of the 125
functions, 21 carry `[fs]`, two carry `[e, fs]`, one carries `[e]`, and
the other 101 perform nothing.
