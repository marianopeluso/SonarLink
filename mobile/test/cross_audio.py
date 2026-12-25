"""Cross-check the Java version of ggwave used by the app against the Python ggwave of the desktop
program: same waveform, and each one decodes the other. SonarLink transmits only with protocol 1.
Usage: python cross_audio.py <classpath of the compiled app and of GGTool>"""
import ggwave, numpy as np, subprocess, os, random, sys, tempfile
ggwave.disableLog() if hasattr(ggwave,'disableLog') else None
J=["java","-cp",sys.argv[1],"GGTool"]
def jenc(payload, proto, vol):
    open("/tmp/p.bin","wb").write(payload)
    subprocess.run(J+["enc","/tmp/p.bin",str(proto),str(vol),"/tmp/w.raw"],check=True,capture_output=True)
    return np.fromfile("/tmp/w.raw",dtype="<f4")
def jdec(sig, chunk=4096):
    sig.astype("<f4").tofile("/tmp/d.raw")
    r=subprocess.run(J+["dec","/tmp/d.raw",str(chunk)],capture_output=True,text=True)
    return [bytes.fromhex(l) for l in r.stdout.split()]
def pdec(sig):
    inst=ggwave.init(); out=[]
    b=sig.astype(np.float32).tobytes()
    for i in range(0,len(b),4096*4):
        r=ggwave.decode(inst,b[i:i+4096*4])
        if r: out.append(r)
    ggwave.free(inst); return out
def pad(w,lead=0.3,tail=1.0): 
    return np.concatenate([np.zeros(int(48000*lead)+random.randint(0,4095),np.float32),w,np.zeros(int(48000*tail),np.float32)])
res=[]
def ok(n,c): res.append((n,bool(c)))
random.seed(7)
alpha=b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/|"
# 1. waveform identical to python ggwave
maxdiff=0
for proto in (0,1,2,3,4,5,6,7,8):
    for L in (1,3,4,17,60,120,140):
        p=bytes(random.choice(alpha) for _ in range(L))
        pw=np.frombuffer(bytes(ggwave.encode(p.decode("utf-8"),protocolId=proto,volume=80)),np.float32)
        jw=jenc(p,proto,80)
        if len(pw)!=len(jw): ok(f"len proto{proto} L{L}",False); continue
        maxdiff=max(maxdiff,float(np.max(np.abs(pw-jw))))
print("max sample difference Java vs python:",maxdiff)
ok("Java waveform == python ggwave (all protocols/lengths)", maxdiff<1e-5)
# 2. python decodes Java, Java decodes python (protocol 1, the one SonarLink uses)
for proto in (1,):
    good_pj=good_jp=0; N=20
    for t in range(N):
        L=random.choice([1,5,30,90,120,140]); p=bytes(random.choice(alpha) for _ in range(L))
        jw=jenc(p,proto,80); 
        if pdec(pad(jw))==[p]: good_pj+=1
        pw=np.frombuffer(bytes(ggwave.encode(p.decode("utf-8"),protocolId=proto,volume=80)),np.float32)
        if jdec(pad(pw))==[p]: good_jp+=1
    ok(f"proto {proto}: Java->python {good_pj}/{N}, python->Java {good_jp}/{N}", good_pj==N and good_jp==N)
# 3. noise + gain, Java vs python decoder agree
agree=0; total=0; jok=pok=0
for t in range(12):
    p=bytes(random.choice(alpha) for _ in range(120))
    pw=np.frombuffer(bytes(ggwave.encode(p.decode("utf-8"),protocolId=1,volume=80)),np.float32)
    sig=pad(pw)*random.uniform(0.05,1.0)
    sig=sig+np.random.normal(0,random.uniform(0.0,0.02),len(sig)).astype(np.float32)
    a=pdec(sig)==[p]; b=jdec(sig)==[p]; total+=1; agree+= (a==b); pok+=a; jok+=b
print(f"noisy: python ok {pok}/{total}, Java ok {jok}/{total}, agree {agree}/{total}")
ok("noisy signals: Java decodes as well as python", jok>=pok)
# 4. chunk size independence (AudioRecord buffers vary)
p=b"SL3|D|05|"+bytes(random.choice(alpha) for _ in range(111))
pw=np.frombuffer(bytes(ggwave.encode(p.decode("utf-8"),protocolId=1,volume=80)),np.float32)
ok("chunk sizes 1000/4096/7777", all(jdec(pad(pw),c)==[p] for c in (1000,4096,7777)))
# 5. utf-8 / binary bytes
p="Città 😀 àèìòù".encode()
ok("utf-8 roundtrip Java->python", pdec(pad(jenc(p,1,80)))==[p])
for n,c in res: print(("PASS " if c else "FAIL ")+n)
print(sum(c for _,c in res),"/",len(res))
sys.exit(0 if all(c for _,c in res) else 1)
