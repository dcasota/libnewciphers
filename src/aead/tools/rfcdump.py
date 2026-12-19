"""Extract hex dump blocks of an RFC text: (section, label, bytes)."""
import re, sys
DUMP = re.compile(r'^\s*([0-9a-f]{3,4})  ((?:[0-9a-f]{2} ){0,15}[0-9a-f]{2})(?:  .*)?$')
SEC = re.compile(r'^((?:\d+\.)+\d*|A\.\d+\.)\s+\S')
def blocks(path):
    out = []; sec = ''; label = ''; cur = None; tv = ''
    for raw in open(path, encoding='ascii', errors='replace'):
        line = raw.rstrip('\n').replace('\f', '')
        if re.match(r'^(Nir & Langley|RFC 8439 )', line): continue
        m = SEC.match(line)
        if m: sec = m.group(1).rstrip('.'); tv = ''
        m = re.match(r'^\s*Test Vector #(\d+)', line)
        if m: tv = m.group(1)
        m = DUMP.match(line)
        if m:
            off = int(m.group(1), 16 if False else 10) if False else None
            data = bytes.fromhex(m.group(2).replace(' ', ''))
            if cur is None or m.group(1) in ('000', '0000'):
                cur = [sec, tv, label, bytearray()]; out.append(cur)
            cur[3] += data
        elif line.strip():
            label = line.strip(); cur = None
            if re.match(r'^\s*(Initial )?Block Counter = (\d+)', line):
                out.append([sec, tv, line.strip(), None])
    return out
if __name__ == '__main__':
    for sec, tv, label, data in blocks(sys.argv[1]):
        print(sec, tv, '|', label[:60], '|', len(data) if data is not None else '-', (data or b'')[:8].hex())
