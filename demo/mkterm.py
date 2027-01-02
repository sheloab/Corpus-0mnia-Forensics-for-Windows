#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-or-later
"""Turn a recording of rec.py into a looping animated terminal SVG and a plain transcript (needs python3-pyte).
usage: mkterm.py RUN.rec OUT.svg OUT.txt "window title" [seconds the collection phase takes in the animation]
Nothing is added or changed: every row is what the terminal showed. Only the timing is adjusted (waiting is shortened, long texts stop for a moment); the last line of the picture says so."""
import html, json, re, sys
import pyte
REC, SVG, TXT, TITLE = sys.argv[1:5]; RUNSEC = float(sys.argv[5]) if len(sys.argv) > 5 else 16.0
COLS, ROWS = 110, 34
rec = [json.loads(l) for l in open(REC)]
PAL = {'default': '#c9d1d9', 'black': '#8b949e', 'red': '#ff7b72', 'green': '#7ee787', 'brown': '#f2cc60', 'yellow': '#f2cc60', 'blue': '#79c0ff',
       'magenta': '#d2a8ff', 'cyan': '#76e3ea', 'white': '#f0f6fc', 'brightblack': '#8b949e', 'brightred': '#ffa198', 'brightgreen': '#7ee787',
       'brightbrown': '#f2cc60', 'brightyellow': '#f2cc60', 'brightblue': '#a5d6ff', 'brightmagenta': '#d2a8ff', 'brightcyan': '#76e3ea', 'brightwhite': '#ffffff'}
scr = pyte.HistoryScreen(COLS, ROWS, history=20000, ratio=.5); stm = pyte.ByteStream(scr)


def snap():
    rows = []
    for y in range(ROWS):
        runs, line = [], scr.buffer[y]
        for x in range(COLS):
            c = line[x]; fg = PAL.get(c.fg, '#' + c.fg if re.fullmatch('[0-9a-f]{6}', c.fg) else PAL['default'])
            k = (fg, bool(c.bold))
            if runs and runs[-1][0] == k: runs[-1][1].append(c.data)
            else: runs.append((k, [c.data]))
        runs = [(k, ''.join(t)) for k, t in runs]
        while runs and not runs[-1][1].strip(): runs.pop()
        if runs: runs[-1] = (runs[-1][0], runs[-1][1].rstrip())
        rows.append(tuple(runs))
    return tuple(rows)


# the collection phase: from the answer YES to the closing summary; its time is pressed into RUNSEC seconds
seen, t_run, t_end = '', None, None
for t, s in rec:
    seen = (seen + re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', s))[-3000:]
    if t_run is None and re.search(r'Collection started', seen): t_run = t
    if t_run is not None and t_end is None and re.search(r'COLLECTION FINISHED', seen): t_end = t
frames, a, last_t, last_a, page = [], 0.0, 0.0, -1.0, 0


def shot(now):
    global last_a
    f = snap()
    if frames and frames[-1][1] == f: return
    if frames and now - frames[-1][0] < 0.02: frames[-1] = (frames[-1][0], f)
    else: frames.append((now, f))
    last_a = now


for t, s in rec:
    d = t - last_t; last_t = t
    inside = t_run is not None and t > t_run and (t_end is None or t < t_end)
    a += d * RUNSEC / max((t_end or rec[-1][0]) - t_run, 1) if inside else min(d, 0.1 if scr.display[scr.cursor.y].startswith('Making') else 1.6)
    if d > 1: page = 0                            # the reader had time
    if inside:
        stm.feed(s.encode('latin-1')); page = 0
    else:                                         # long text that comes at once: stop after each page so that it can be read
        for part in re.split(r'(?<=\n)', s):
            n = len(scr.history.top); stm.feed(part.encode('latin-1')); page += len(scr.history.top) - n
            if page >= 24:
                shot(a); a += 3.0; page = 0
    if a - last_a >= (0.4 if inside else 0.12) or not frames: shot(a)
shot(a + 0.1)
END = frames[-1][0] + 8.0                         # hold the last screen for 8 s, then start again

hist = [''.join(l[x].data for x in range(COLS)).rstrip() for l in scr.history.top] + [l.rstrip() for l in scr.display]
while hist and not hist[-1]: hist.pop()
open(TXT, 'w').write('\n'.join(hist) + '\n')

CW, LH, PAD, TOP = 7.22, 17, 14, 34
W, H = int(PAD * 2 + COLS * CW) + 4, TOP + ROWS * LH + 30
real = rec[-1][0]; note = 'Real recording' + (f', timing adjusted for reading (real time {int(real // 60)} min {int(real % 60):02d} s)' if real > 90 else '')
ids, defs, body = {}, [], []
for n, (t, rows) in enumerate(frames):
    use = []
    for y, r in enumerate(rows):
        if not r: continue
        if r not in ids:
            ids[r] = f'r{len(ids)}'; x, sp = 0, []
            for (fg, b), txt in r:
                if txt.strip():
                    lead = len(txt) - len(txt.lstrip())
                    sp.append(f'<tspan x="{PAD + (x + lead) * CW:.1f}" fill="{fg}"{" font-weight=\"700\"" if b else ""}>{html.escape(txt.strip())}</tspan>')
                x += len(txt)
            defs.append(f'<text id="{ids[r]}" xml:space="preserve">{"".join(sp)}</text>')
        use.append(f'<use href="#{ids[r]}" y="{TOP + (y + 1) * LH - 4}"/>')
    b, e = t / END, (frames[n + 1][0] / END if n + 1 < len(frames) else 1.0)
    if n == 0: val, key = ('1;0', f'0;{e:.5f}')
    elif n + 1 == len(frames): val, key = ('0;1', f'0;{b:.5f}')
    else: val, key = ('0;1;0', f'0;{b:.5f};{e:.5f}')
    body.append(f'<g opacity="{1 if n + 1 == len(frames) else 0}"><animate attributeName="opacity" calcMode="discrete" dur="{END:.2f}s" repeatCount="indefinite" '
                f'values="{val}" keyTimes="{key}"/>{"".join(use)}</g>')
svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="12">',
       f'<title>{html.escape(TITLE)}</title><rect width="{W}" height="{H}" rx="8" fill="#0d1117"/>',
       '<circle cx="18" cy="16" r="5" fill="#ff5f56"/><circle cx="34" cy="16" r="5" fill="#ffbd2e"/><circle cx="50" cy="16" r="5" fill="#27c93f"/>',
       f'<text x="{W / 2:.0f}" y="20" fill="#8b949e" text-anchor="middle">{html.escape(TITLE)}</text>',
       f'<text x="{W - PAD}" y="{H - 10}" fill="#6e7681" font-size="10.5" text-anchor="end">{note}</text>', '<defs>', *defs, '</defs>', *body, '</svg>']
open(SVG, 'w').write('\n'.join(svg) + '\n')
print(f'{len(frames)} screens, {len(ids)} rows, loop {END:.1f} s, real {real:.0f} s, {len("".join(svg)) // 1024} KB')
