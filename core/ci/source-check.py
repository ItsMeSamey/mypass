"""Local cross-check, independent of compilation. Run from package root."""
from pathlib import Path
import re, tomllib
src = Path("src/mypass_local_v2.rs").read_text()
header = Path("bindings/mypass_local_v2.h").read_text()
jni = Path("bindings/local_v2_jni.c").read_text()
java = Path("bindings/LocalV2.java").read_text()
manifest = tomllib.loads(Path("Cargo.toml").read_text())
assert manifest["package"]["name"] == "mypass-core"
assert all((v if isinstance(v,str) else v['version']).startswith('=')
           for group in ['dependencies','dev-dependencies'] for v in manifest[group].values())
names = set(re.findall(r'extern "C" fn mypass_local_v2_(\w+)\(',src))
assert names == set(re.findall(r'mypass_local_v2_(\w+)\(', header)) == set(
    re.findall(r'mypass_local_v2_(\w+)\(', jni))
methods = {re.sub(r'_([a-z])',lambda m:m[1].upper(), n) for n in names}
assert methods == set(re.findall(r'native \w+ (\w+)\(',java))
assert methods == set(re.findall(r'JNICALL JNI_METHOD\((\w+)\)',jni))
assert len(names)==9
for path in Path("src").glob("*.rs"):
    assert not re.search(r'\b(fn purge|println!|eprintln!|dbg!)',path.read_text())
print("PASS 9 C, Rust export and Java/JNI names, direct pins and no purge or debug macros")
print("Rust tests declared", sum(p.read_text().count("#[test]") for g in ["src","tests"] for p in Path(g).glob("*.rs")))

# Check the maximum decimal widths against the exact compact JSON layout.
# This supplements, and cannot replace, the Rust serialization tests.
import json
def width(value):
    return len(json.dumps(value,separators=(',',':')).encode())
uid = [255]*16
last = 2**64-1
r = {"id":uid,"deleted":None,"item":{"secure_note":{"title":"x","body":"x"}}}
deleted = dict(r,deleted=last)
entry = {"request":uid,"revision":uid,"parent":uid,"conflict":False,"record":deleted}
hist = {"revisions":[]}
doc = {"schema":3,"vault":uid,"created_by":uid,"migrated_by":uid,"history":hist}
assert width(doc)-width(hist) <= 512
assert 1+width(entry)-width(r)+width(deleted)-width(r) <= 512+16
assert 12288*41+36 <= 512*1024+64
assert 3*4*1024**2+3*4096*512+512 <= 20*1024**2
print("PASS JSON envelope, deletion transition and summary bounds (independent model)")

# A name match alone would miss an ABI-breaking signature drift.
for name,arity in dict(open=4,submit=3,cancel=3,poll=5,reply_copy=3,reply_free=1,
                       lock_exact=3,close_join=1,now_ms=0).items():
    for code in (src,header):
        raw = re.search(r'\bmypass_local_v2_'+name+r'\(([^)]*)\)',code)[1]
        args = [s.strip() for s in raw.split(',') if s.strip() not in ('','void')]
        assert len(args)==arity,(name,args)
    native = re.sub(r'_([a-z])',lambda m:m[1].upper(),name)
    expected = arity - int(name in ('open','submit','poll','reply_copy'))
    assert len(re.findall('ByteBuffer',re.search(r'native \w+ '+native+r'\(([^)]*)\)',java)[1]))==expected
    assert len(re.findall(r'\bjobject\b',re.search(r'JNICALL JNI_METHOD\('+native+r'\)\(([^)]*)\)',jni)[1]))==expected
print("PASS ABI v2 argument counts across Rust, C, JNI and Java")
