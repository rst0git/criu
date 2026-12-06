# Memory page compression

CRIU can compress the memory pages it saves during dump. The pagemap
describes how to find each range of virtual addresses in the pages image.
With compression enabled, the pagemap also tells restore how many bytes
each block occupies and how to turn those bytes back into pages.

## From the page pipe to the image

The dumper reads consecutive pages from the page pipe and groups them into
blocks. A block ends at or before the end of its pagemap entry. CRIU splits
entries at virtual memory area (VMA) boundaries so that restore can populate
each mapping independently. The final block of an entry can therefore be
shorter than the configured block size.

If every byte in a block is zero, the writer omits its payload. Otherwise it
tries LZ4 and keeps the result if it takes less than seven eighths of the
original space. At or above that threshold, the writer stores the original
bytes to save the cost of decoding them on restore. If every block in a
present entry is raw, the payload already has the ordinary contiguous page
layout. The writer omits the optional `blocks` field and restore can read
the whole range as ordinary pages.

## Reading the pagemap

The header of a pagemap image gives the `pages_id` of its `pages-*.img`
file. Each present entry gives a starting virtual address and a page count.
When the entry has a `blocks` field, `pages_per_block` gives the block
width in memory and `block_sizes` gives the stored byte count for each block
in order.

For example, consider a five-page entry on a host with 4 KiB pages. With
`pages_per_block = 2` and `block_sizes = [0, 600, 4096]`, the entry has
the following layout. Offsets are relative to the start of its payload.

| Pages in memory | Decoded bytes | Stored bytes | Location in the pages image |
| --- | ---: | ---: | --- |
| 1 and 2 | 8192 | 0 | All zero, no payload |
| 3 and 4 | 8192 | 600 | One LZ4 block at offset 0 |
| 5 | 4096 | 4096 | Raw page at offset 600 |

The last block is raw because its stored size equals the size of the one
page left in the entry. From the start of the payload, restore can skip the
whole entry using `total_payload_size`, which is 4696 bytes here. To find
page 5, it adds the stored sizes of the preceding blocks. If an entry has
the `PE_PAYLOAD_ALIGNED` flag, the reader first rounds the file offset up
to a host-page boundary. Any padding before the payload is excluded from
the block sizes and their total.

## Restoring pages

A local reader asked for page 3 reads the 600-byte payload and decodes both
pages. It copies the requested page and caches the decoded block so a later
request for page 4 can reuse it. If both pages are requested together,
CRIU can decode straight into the destination. Page 5 can be read directly
at its file offset, while pages 1 and 2 can be filled with zeros without
reading the pages image.

For an ordinary private mapping containing an LZ4 block, CRIU maps the
memory early and decodes it before switching to the restorer blob. The
blob can read raw ranges and fill zero ranges itself. This lets CRIU defer
eligible ranges until the final mappings are in place. HugeTLB and
external-plugin mappings need this path, so the dumper stores their pages
as raw or zero blocks.

For larger reads, CRIU batches the work and limits both the number of
decoded pages and the bytes of encoded input in flight. By default the
calling thread decodes its batch. With parallel decompression enabled,
workers can decode independent blocks or fill large zero ranges. Restore
shares the worker budget across tasks. When a second input buffer is
available, the local reader can fetch the next batch while workers decode
the current one.

## Block size and transport

| Dump path | Default with `--compress` | How the pages are handled |
| --- | --- | --- |
| Local images | 256 KiB | The pagemap reader can seek within entries. An explicit block size can be any multiple of the host page size up to 4 MiB. |
| Page server | One host page | The dump client selects compression. The protocol sends one stored size per page, followed by that many bytes. |
| Image streaming | One host page | The streaming reader consumes the payload in order and expects one block size per page. |

Only the local image path supports multi-page blocks. For block size, LZ4
acceleration, and restore concurrency options, see the [CRIU manual](../criu.txt).

## Incremental images

A compressed pre-dump can be followed by an uncompressed final dump. If
page 3 changed between the two, the final image can store it as an ordinary
page while referring restore to the parent for page 4. The reader follows
that reference by virtual address and uses the parent's pagemap to decode
the two-page block containing page 4. Each layer describes its own pages.
The chain retains image version V1.2 so that a build without LZ4 support
can reject it before attempting to read compressed pages from a parent.

When reclaiming space by punching holes, CRIU skips entries with block
metadata. A logical page can share an LZ4 block with another page, and
adjacent payloads can share a filesystem block. Reclaiming space using
ordinary page offsets could discard data still needed for restore.

## Inspecting a checkpoint

In the image directory, set `pid` to the process ID used in the pagemap
filename and display its header and entries with CRIT.

```sh
crit show "pagemap-$pid.img"
```

Use the header's `pages_id` to identify the corresponding pages image.
For each present entry with block metadata, compare its stored sizes with
the decoded block lengths as in the example above. For offline compression
and decompression of a checkpoint directory, see the [CRIT manual](../crit.txt).
