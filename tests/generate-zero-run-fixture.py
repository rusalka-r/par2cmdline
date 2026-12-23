#!/usr/bin/env python3
"""Generate zero-run.tar.gz: a file with a long run of a block that the set has many times."""

import gzip
import pathlib
import subprocess
import sys
import tarfile
import tempfile

BLOCKSIZE = 262144


def block(value):
    return bytes([value]) * BLOCKSIZE


def normalize(info):
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    return info


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: generate-zero-run-fixture.py PAR2_BINARY OUTPUT_TAR_GZ")

    par2 = pathlib.Path(sys.argv[1]).resolve()
    output = pathlib.Path(sys.argv[2]).resolve()

    # Four zero blocks between blocks that are all different. The zero
    # blocks have one checksum, so every window of zeros matches all four.
    head = b"".join(block(value) for value in range(1, 5))
    zeros = block(0) * 4
    tail = b"".join(block(value) for value in range(5, 9))

    with tempfile.TemporaryDirectory() as temp_name:
        temp = pathlib.Path(temp_name)
        data = temp / "data.bin"
        data.write_bytes(head + zeros + tail)
        recovery = temp / "recovery.par2"

        subprocess.run(
            [str(par2), "c", "-q", f"-s{BLOCKSIZE}", "-c0", str(recovery), "data.bin"],
            cwd=temp,
            check=True,
        )

        # A download that lost some articles: 2 MiB more zeros after the
        # zero blocks, so that the blocks after them are no longer aligned.
        data.write_bytes(head + zeros + bytes(32 * BLOCKSIZE) + tail)

        with gzip.GzipFile(output, "wb", mtime=0) as compressed, \
                tarfile.open(fileobj=compressed, mode="w") as archive:
            archive.add(recovery, arcname="recovery.par2", filter=normalize)
            archive.add(data, arcname="data.bin", filter=normalize)


if __name__ == "__main__":
    main()
