#!/usr/bin/env python3
"""A manifest.safe for a test product folder: every .dat file with its size and MD5, in the
structure tools/s1_manifest.py reads. --wrong NAME writes a wrong MD5 for that file."""
import hashlib
import os
import sys

d = sys.argv[1]
wrong = sys.argv[3] if len(sys.argv) > 3 and sys.argv[2] == "--wrong" else None
L = ['<?xml version="1.0"?>', '<xfdu:XFDU xmlns:xfdu="urn:ccsds:schema:xfdu:1"><dataObjectSection>']
for fn in sorted(os.listdir(d)):
    if not fn.endswith(".dat"):
        continue
    b = open(os.path.join(d, fn), "rb").read()
    md5 = "0" * 32 if fn == wrong else hashlib.md5(b).hexdigest()
    L.append('<dataObject ID="%s"><byteStream mimeType="application/octet-stream" size="%d">'
             '<fileLocation locatorType="URL" href="./%s"/><checksum checksumName="MD5">%s</checksum>'
             '</byteStream></dataObject>' % (fn, len(b), fn, md5))
L.append('</dataObjectSection></xfdu:XFDU>')
open(os.path.join(d, "manifest.safe"), "w").write("\n".join(L) + "\n")
