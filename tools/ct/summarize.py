# Summarize memcheck logs: per target, unique (kind, first frame inside libnewciphers) with counts.
# Reads the fixed directory ./ctlogs (created by ct_run.sh in the work dir); takes no arguments,
# so no externally supplied path is ever opened.
import os, re, collections
d = os.path.join(os.getcwd(), 'ctlogs')
for f in sorted(os.listdir(d)):
    if not f.endswith('.log'): continue
    txt = open(os.path.join(d, f), encoding='utf-8', errors='replace').read()
    m = re.search(r'ERROR SUMMARY: (\d+) errors from (\d+) contexts', txt)
    tot = m.group(0) if m else 'no summary'
    # ct_run.sh appends the exit code of ct_check. Anything but 0 means that the target did not
    # run to its end (unknown instruction under Valgrind, implementation not available, failed
    # functional check): its "0 errors" would be a false "clean".
    e = re.search(r'^ct_check exit code: (\d+)$', txt, re.M)
    if e and e.group(1) != '0':
        tot += f' -- NOT VALID: ct_check exit code {e.group(1)}, the target did not run to its end'
    blocks = re.split(r'==\d+== \n', txt)
    agg = collections.Counter()
    for b in blocks:
        if 'Conditional jump' in b: kind = 'BRANCH'
        elif 'Use of uninitialised value' in b: kind = 'ADDR'
        elif 'Syscall param' in b: kind = 'SYSCALL'
        else: continue
        frames = re.findall(r'(?:at|by) 0x[0-9A-F]+: (\S+) \(([^)]*)\)', b)
        fr = frames[0] if frames else ('?', '?')
        caller = frames[1][0] if len(frames) > 1 else ''
        agg[(kind, fr[0], fr[1], caller)] += 1
    print(f'## {f[:-4]}: {tot}')
    for (k, fn, loc, caller), n in sorted(agg.items(), key=lambda x: -x[1])[:25]:
        print(f'   {k:6} {fn} [{loc}] <- {caller}')
