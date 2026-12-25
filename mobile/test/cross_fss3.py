#!/usr/bin/env python3
"""Cross-check SonarLink Mobile (Java: SonarCrypto + Fss3) against SonarLink desktop (Python):
chat messages and file transfers with a password (FSS3) and not encrypted, in both directions.
Usage: python cross_fss3.py <path to the desktop program> <classpath of the compiled bridge>"""
import hashlib, importlib.util, os, subprocess, sys
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
spec = importlib.util.spec_from_file_location('sl', sys.argv[1]); S = importlib.util.module_from_spec(spec)
sys.modules['sl'] = S
spec.loader.exec_module(S)
CP = sys.argv[2]
def java(*args, inp=''):
    return subprocess.run(['java', '-cp', CP, 'org.sonarlink.mobile.SonarTestBridge', *args], input=inp,
                          capture_output=True, text=True, check=True).stdout.strip().splitlines()
pw = 'Prova-SonarLink-2026'
ok = 0
# chat Java -> Python
frames = java('chat-enc', pw, 'Ciao dal telefono è ok')
ca = S.ChatAssembler()
for f in frames:
    ev = ca.feed(f)
if ev:
    kind, payload = ev
    import base64
    ct, pt = S.fss3_decrypt(base64.b64decode(payload), pw)
    assert pt.decode() == 'Ciao dal telefono è ok'; ok += 1
# chat Python -> Java
mid, fr = S.frames_for('A', S._b64_slices(S.fss3_encrypt('Risposta dal PC'.encode(), S.CONTENT_TEXT, pw)))
assert java('chat-dec', pw, inp='\n'.join(fr)) == ['Risposta dal PC']; ok += 1
# file Python -> Java, both modes
data = os.urandom(900) + b'fine'
for mode in (0, 1):
    payload = S.text_file_payload('note.txt', data)
    fr = S.build_frames(S.TYPE_TEXT_FILE, payload) if mode == 0 else \
        S.build_frames(S.TYPE_FSS3, S.fss3_encrypt(payload, S.CONTENT_FILE, pw))
    out = java('file-dec', pw, inp='\n'.join(fr))
    assert out[-1].endswith(hashlib.sha256(data).hexdigest()), out; ok += 1
# file Java -> Python, both modes
p = '/tmp/_sl_cross.bin'; open(p, 'wb').write(data)
for mode in ('0', '1'):
    fr = java('file-enc', mode, pw, 'key.fss3key', p)
    ta = S.TransferAssembler()
    for f in fr:
        ev = ta.feed(f)
    assert ev[0] == 'done', ev
    blob = ev[2]
    if ev[1] == S.TYPE_FSS3:
        blob = S.fss3_decrypt(blob, pw)[1]
    name, got = S.split_file_payload(blob)
    assert name == 'key.fss3key' and got == data; ok += 1
print(f'cross_fss3: {ok} checks OK')
