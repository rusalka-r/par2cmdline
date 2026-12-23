#!/usr/bin/env python3
"""Generate the zero-run fixtures: a file with a long run of a block that the set has many times.

zero-run.tar.gz has 4 zero blocks of 256 KiB. Without a fix, each byte of the
run costs a full block hash. zero-run-many.tar.gz has 32752 zero blocks of
64 bytes. There, each byte of the run must not visit all the zero blocks.
"""

import gzip
import pathlib
import subprocess
import sys
import tarfile
import tempfile

VARIANTS = {
    # name: (block size, zero blocks, extra zero bytes)
    "zero-run": (256 * 1024, 4, 2 * 1024 * 1024),
    "zero-run-many": (64, 32752, 8 * 1024 * 1024),
}


def normalize(info):
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    info.mtime = 0
    return info


def main():
    if len(sys.argv) != 4 or sys.argv[2] not in VARIANTS:
        raise SystemExit(
            "usage: generate-zero-run-fixture.py PAR2_BINARY "
            + "|".join(VARIANTS) + " OUTPUT_TAR_GZ"
        )

    par2 = pathlib.Path(sys.argv[1]).resolve()
    blocksize, zeroblocks, extra = VARIANTS[sys.argv[2]]
    output = pathlib.Path(sys.argv[3]).resolve()

    def block(value):
        return bytes([value]) * blocksize

    # Zero blocks between blocks that are all different. The zero blocks have
    # one checksum, so every window of zeros matches all of them.
    head = b"".join(block(value) for value in range(1, 5))
    zeros = bytes(zeroblocks * blocksize)
    tail = b"".join(block(value) for value in range(5, 9))

    with tempfile.TemporaryDirectory() as temp_name:
        temp = pathlib.Path(temp_name)
        data = temp / "data.bin"
        data.write_bytes(head + zeros + tail)
        recovery = temp / "recovery.par2"

        subprocess.run(
            [str(par2), "c", "-q", f"-s{blocksize}", "-c0", str(recovery), "data.bin"],
            cwd=temp,
            check=True,
            stdout=subprocess.DEVNULL,
        )

        # A download that lost some articles: more zeros after the zero
        # blocks, so that the blocks after them are no longer aligned.
        data.write_bytes(head + zeros + bytes(extra) + tail)

        with gzip.GzipFile(output, "wb", mtime=0) as compressed, \
                tarfile.open(fileobj=compressed, mode="w") as archive:
            archive.add(recovery, arcname="recovery.par2", filter=normalize)
            archive.add(data, arcname="data.bin", filter=normalize)


if __name__ == "__main__":
    main()
