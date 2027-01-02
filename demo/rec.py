#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
"""Record a real interactive C0F run in a terminal of 110 x 34 and type the answers of a scenario file.
usage: rec.py SCENARIO.json OUT.rec      OUT.rec: one JSON line per output chunk [seconds, text in latin-1]
scenario: {"cmd": [...], "steps": [["regex to wait for (a question that does not come is passed over)", "text to type", seconds to wait first], ...], "end": "regex", "max": seconds}"""
import fcntl, json, os, pty, re, select, struct, sys, termios, time
sc = json.load(open(sys.argv[1])); out = open(sys.argv[2], 'w')
pid, fd = pty.fork()
if pid == 0:
    os.environ['TERM'] = 'xterm-256color'; os.execvp(sc['cmd'][0], sc['cmd'])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', 34, 110, 0, 0))
t0 = time.time(); buf = ''; steps = sc['steps'][:]; ended = None
ansi = re.compile(r'\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]|\r')
def pump(wait):
    global buf
    r, _, _ = select.select([fd], [], [], wait)
    if not r: return True
    try: d = os.read(fd, 65536)
    except OSError: return False
    if not d: return False
    s = d.decode('latin-1'); out.write(json.dumps([round(time.time() - t0, 3), s]) + '\n'); out.flush()
    buf = (buf + ansi.sub('', s))[-6000:]; return True
def rest(sec):
    e = time.time() + sec
    while time.time() < e:
        if not pump(0.05): return False
    return True
alive = True
while alive and time.time() - t0 < sc.get('max', 3600):
    alive = pump(0.2)
    hit = next((i for i, x in enumerate(steps) if re.search(x[0], buf)), None)   # questions that do not come are passed over
    if hit is not None:
        _, text, d = steps[hit]; del steps[:hit + 1]; rest(d); buf = ''
        for c in text:
            os.write(fd, c.encode()); rest(0.09 if c not in '\r\n' else 0.3)
    elif not steps and ended is None and re.search(sc['end'], buf): ended = time.time()
    if ended and time.time() - ended > 3: break
print('steps left', len(steps), 'ended', bool(ended), 'seconds', int(time.time() - t0)); out.close()
