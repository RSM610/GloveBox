# gbcarve (H1)

Searches a raw disk image for data that must be gone: the marker strings a scenario seeded, and byte patterns such as the device secret and wrappers a debug build exports (S2). It can also report the blocks of a byte range that are not all zero (S2: after the boot-time erase, the vault and keystore partitions hold nothing else). Test: UT-H1-01 (tab 7); scenarios S2 and S4.

| File | What |
| --- | --- |
| `gbcarve.h`, `gbcarve.c` | Argument parsing, the list file, the streamed search, the report |
| `main.c` | The command line |

```
gbcarve -l LIST [-r FROM:LENGTH] [-z BLOCK] [-n MAX] IMAGE
```

| Option | Meaning |
| --- | --- |
| `-l` | The list file: one pattern per line. Text is searched as ASCII, UTF-16LE and UTF-16BE; `hex:<bytes>` is searched as bytes. Blank lines and lines starting with `#` are skipped. Up to 256 patterns (a text line counts three); text up to 256 printable ASCII characters with no space at either end (search for spaces with `hex:`), bytes up to 1024. Refused, naming the line: a `hex:` prefix not in lower case, a NUL byte, a line over 4096 characters, a list over 16 MiB. |
| `-r` | Search only `LENGTH` bytes from byte `FROM` (a partition). Numbers are decimal, or hex after `0x`; a leading zero is still decimal, never octal. Offsets in the report stay counted from the start of the image. |
| `-z` | Also report `BLOCK`-byte blocks of the range that are not all zero (512 to 1048576, a power of two; `FROM` must be a multiple of it). A shorter last block counts as a block. |
| `-n` | How many offsets are listed per pattern, and nonzero runs listed (default 20; `0` lists counts only). |

Exit status: 0 nothing found, 1 something found, 2 usage or I/O error. An empty image or range, a range not inside the image, an image that gets shorter while it is read, and a report that cannot be written are all errors (2), never "nothing found".

Example report:

```
image "after.img", bytes 0 to 1073741824 (1073741824 bytes)
none  "GBMARK-NAV-A" ascii
none  "GBMARK-NAV-A" utf-16le
none  "GBMARK-NAV-A" utf-16be
none  hex pattern on list line 4 (32 bytes)
nonzero 4096-byte blocks: none
RESULT NONE: nothing found
```

Rules the code keeps:

- The image (a regular file or a block device) is read in chunks of 1 MiB, never whole; a match that spans two chunks is found once. Overlapping matches all count. Offsets are bytes from the start of the image.
- A UTF-16LE string that follows a zero byte also contains its UTF-16BE form one byte earlier (and the other way round); both are reported because both byte sequences are on the disk.
- Byte patterns are reported by their list line, never printed: the list may hold the device secret. Text is printed escaped (`\xHH` for `"`, `\` and anything not printable).
- The list and image are opened without blocking (a FIFO is refused at once) and must be a regular file (the image may be a block device). A file that gets shorter while it is read is an error, not a clean result.
