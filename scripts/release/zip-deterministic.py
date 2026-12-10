"""Usage: python3 -I zip-deterministic.py <out.zip> <epoch> <base-dir> <member>...

Writes a reproducible zip: members (files or directories under <base-dir>,
given relative to it) are added sorted, with the fixed timestamp <epoch>,
fixed permissions and no extra fields. Used because `zip` is not guaranteed on
CI's Windows shell while Python is.
"""
import os
import sys
import time
import zipfile


def main():
    out, epoch, base, members = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4:]
    # zip cannot store dates before 1980.
    stamp = time.gmtime(max(epoch, 315532800))[:6]
    names = []
    for m in members:
        p = os.path.join(base, m)
        if os.path.isdir(p):
            for d, _, fs in os.walk(p):
                names += [os.path.relpath(os.path.join(d, f), base) for f in fs]
        else:
            names.append(m)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for n in sorted(set(names)):
            info = zipfile.ZipInfo(n.replace(os.sep, "/"), stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3
            exe = n.endswith(".exe")
            info.external_attr = ((0o100755 if exe else 0o100644) << 16)
            with open(os.path.join(base, n), "rb") as f:
                z.writestr(info, f.read())


main()
