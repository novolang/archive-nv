# Security

archive-nv reads archives that other people write and turns them into
files on a disk.  This page lists where that data enters the package, the
limits the package holds it to, what a caller gets at each limit, and the
assessment the package has had.

## Untrusted input

| Entry | Sender | Limits | At the limit | Reach |
| --- | --- | --- | --- | --- |
| `arcread.extract_file`, `extract_file_with`, `extract_bytes`, `extract_from`: a tar, tar.gz, tar.zst, tar.lz4 or zip | The author of the archive: a download, an upload to a service, a file the user opens | The policy's limits: one member's bytes, all members' bytes with hard-link copies counted, members, segments in a name, bytes in a segment.  `defaults()` sets 1 GiB, 8 GiB, 100 000, 64 and 255; `permissive()` sets none.  A symbolic link's resolution follows at most 40 links and 4096 segments.  A zip link target is at most 4096 bytes.  tar-nv's reader limits apply to every tar: an extended header 1 MiB, 1024 records, a path 65536 bytes. | `ArcLimitExceeded` naming the limit, or `ArcMemberRefused` with the reason; a skipping policy skips the member and the report names it.  The extraction stops at a refusal and leaves what it wrote. | Files, directories and, when the policy allows, links under the root the caller names, and nothing outside it.  `[fs]` and the caller's stream. |
| `arclist.list_file`, `list_bytes`, `list_from` | As above | A zip member's data is not decoded, apart from a link target.  A tar's data is decoded and read, not held or handed out. | An archive fault | Reads only. |
| `arcread.read_member`, `read_member_bytes` | As above | The member's own declared size decides what is decoded. | An archive fault | Reads only. |
| `arcguard.judge`: one member's name, kind and link target | As above | Time grows with the member's own segments and the links its target meets, not with the members before it. | `ArcRefuse` or `ArcSkip` | None: performs nothing. |

The guard decides every destination path.  What it checks:

- a name: absolute paths, drive letters, UNC paths, backslashes, `..`
  segments, NUL, empty segments, and a segment ending in a dot or a space
  are refused;
- the tree: a member below a link or a file this extraction wrote, below
  a name that differs from such a link only by case, or replacing a
  directory it wrote, is refused;
- a symbolic link: its target is resolved one segment at a time through
  the links this extraction wrote; a `..` is taken only after a directory
  it made or the link's own new parents; a target that leaves the root is
  refused;
- a hard link: resolved the same way, it must end at a regular file this
  extraction wrote, and its copy counts against the total.

The disk layer checks what the guard cannot see: every directory above a
member and every segment of a link's resolved target is checked with
`fs.is_symlink`, so nothing is written or copied through a link that was
already on the disk.  A hard link's source must be a regular file.  Modes
are restored only when the policy asks, and never with the set-user-ID,
set-group-ID or sticky bit.  Devices and FIFOs are not made.

A zip is held whole, because its directory is at its end.  Before any
member is handed out, the members' data spans are checked not to overlap.
Then one member is decoded at a time, a member over the member limit is
judged by its declared size without being decoded, and the decoded total
is checked before each member.

A tar inside a gzip, Zstandard or LZ4 stream is decoded a slice of the
input at a time: 64 KiB for gzip and LZ4, 2 KiB for Zstandard, which is
the size at which the codec's largest ratio makes 64 MiB at most.  A call
of the pump stops decoding once it has made 16 MiB of tar and keeps the
rest of its input for the next call, so the events one call returns, which
the caller holds until it has judged them, are bounded however well the
input compresses.  The extraction judges a member at its header, before
the next call decodes any of its data.  The decoder is given no output
limit of its own: the policy's limits on members and on the total decide
what is written.  A policy that skips members instead of refusing them
still decodes the data of the members it skips, so the time a skipped
member costs follows its decoded size.

## Assessment

| | |
| --- | --- |
| Date | 2026-12-05 |
| Commit read | `main` at 0.1.2 |
| Fixed in | 0.2.0 |

What was read: `arcguard`, `arcread`, `arcpump` and `arclist`, for a
destination path that can leave the root, a link that can be written or
followed out of it, a write through a link, a limit that does not bound
memory or time, and work per member that grows with earlier members.

What was tried: chains of links that climb through each other, in both
orders and in tar and zip; loops of links; targets of more segments than
the bound; links and files already in the destination; hard links to
directories, to links and to files the archive did not write; a
directory replaced by a link; names that differ only by case; the
classic names (absolute, drive letter, backslash, `..`, NUL, trailing
dot and space); a FIFO; set-user-ID and set-group-ID modes; zips whose
members overlap, whose members pass the member limit, and whose members
together pass the total; and 600 archives from a seeded mutation loop
extracted under three policies.  After every extraction the test walks
the directory it created around the root and requires that nothing
beside the root changed and that no link under the root leads out.
These are `tests/escape_tests.nv`.  An extraction of 100 000 directories
takes about 6 seconds.

What changed in 0.2.0 is listed in `CHANGELOG.md`.
