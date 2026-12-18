# Converts google/hctr2 test_vectors/ours/HCTR2/HCTR2_AES{128,192,256}.json to tests/kat/accordion/.
#   python -I src/accordion/tools/conv_hctr2.py
# No arguments; fixed paths relative to this file.  Copy google/hctr2's test_vectors/ours/HCTR2/
# directory to src/accordion/tools/upstream/google-hctr2-vectors/ (not committed) before running.
import json, pathlib

TOOLS = pathlib.Path(__file__).resolve().parent
SRC = TOOLS / "upstream" / "google-hctr2-vectors"
DST = TOOLS.parents[2] / "tests" / "kat" / "accordion"

for ks in (128, 192, 256):
    vs = json.loads((SRC / ("HCTR2_AES%d.json" % ks)).read_text())
    lines = ["# HCTR2-AES-%d test vectors converted from google/hctr2 test_vectors/ours/HCTR2/HCTR2_AES%d.json" % (ks, ks),
             "# (commit 0b0b5375b7aa866c6dfc55cd3f11bb07d2b7aa46). One vector per line: key tweak plaintext ciphertext ('-' = empty)"]
    for v in vs:
        assert v["cipher"]["blockcipher"]["lengths"]["key"] * 8 == ks
        t = v["input"]["tweak_hex"] or "-"
        lines.append("%s %s %s %s" % (v["input"]["key_hex"], t, v["plaintext_hex"], v["ciphertext_hex"]))
    (DST / ("hctr2_aes%d.txt" % ks)).write_text("\n".join(lines) + "\n", newline="\n")
    print(ks, len(vs))
