from pathlib import Path
import urllib.request,ssl,certifi,json,hashlib,tarfile,io,tomllib,zipfile,sys
root=Path.cwd()
cache=root/"build"/"license-inputs"
cache.mkdir(parents=True,exist_ok=True)
ctx=ssl.create_default_context(cafile=certifi.where())
def get(url,max_size=80_000_000):
 with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"BLAZAR-redistribution-audit"}),context=ctx,timeout=25) as r:
  data=r.read(max_size+1)
 if len(data)>max_size:raise ValueError("Oversized public dependency")
 return data
def write(name,data):
 p=cache/name
 if p.exists() and p.read_bytes()!=data:raise ValueError("Input drift: "+name)
 p.write_bytes(data)
 return p
def sdist(name,version):
 p=cache/(name+"-"+version+".tar.gz")
 if p.exists():return p.read_bytes()
 d=json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))
 f=next(x for x in d["urls"] if x["packagetype"]=="sdist")
 blob=get(f["url"])
 assert hashlib.sha256(blob).hexdigest()==f["digests"]["sha256"]
 return write(p.name,blob).read_bytes()
for name,version in [("pydantic_core","2.50.5"),("rpds-py","2026.9.1"),("certifi","2026.11.20")]:
 b=sdist(name,version)
 print(name,version,len(b),flush=True)
 with tarfile.open(fileobj=io.BytesIO(b),mode="r:gz") as t:
  locks=[x for x in t.getmembers() if x.name.endswith("/Cargo.lock") and x.isfile()]
  if locks:
   lock=tomllib.loads(t.extractfile(locks[0]).read().decode())
   items=lock.get("package",[])
   print("cargo",name,len(items),[(p["name"],p["version"]) for p in items if not p.get("source","").startswith("registry+")],flush=True)
   write(name+"-Cargo.lock",t.extractfile(locks[0]).read())
  elif name!="certifi":raise ValueError("Missing native dependency lock")
z=write("python-3.11.9-embed-amd64.zip",get("https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip"))
with zipfile.ZipFile(z) as f:
 for n in ("python311.dll","vcruntime140.dll","vcruntime140_1.dll","libcrypto-3.dll","libssl-3.dll","libffi-8.dll"):
  path=Path(sys.base_prefix)/n
  if not path.exists():path=Path(sys.base_prefix)/"DLLs"/n
  assert hashlib.sha256(path.read_bytes()).digest()==hashlib.sha256(f.read(n)).digest(),n
 print("OFFICIAL_CPYTHON_RUNTIME_BYTES_MATCH",flush=True)
 write("CPython-3.11.9-LICENSE.txt",f.read("LICENSE.txt"))
for name,url in {
 "OpenSSL-LICENSE.txt":"https://raw.githubusercontent.com/openssl/openssl/openssl-3.0.13/LICENSE.txt",
 "Expat-COPYING.txt":"https://raw.githubusercontent.com/libexpat/libexpat/R_2_6_0/expat/COPYING",
 "zlib-LICENSE.txt":"https://raw.githubusercontent.com/madler/zlib/v1.3.1/LICENSE",
 "cpython-get-externals.txt":"https://raw.githubusercontent.com/python/cpython/v3.11.9/PCbuild/get_externals.bat",
 "CPython-LICENSE-source.txt":"https://raw.githubusercontent.com/python/cpython/v3.11.9/LICENSE",
 "CPython-license-doc.rst":"https://raw.githubusercontent.com/python/cpython/v3.11.9/Doc/license.rst",
 "xz-COPYING.txt":"https://raw.githubusercontent.com/python/cpython-source-deps/xz-5.2.5/COPYING",
 "wit-bindgen-rt-LICENSE-MIT.txt":"https://raw.githubusercontent.com/bytecodealliance/wit-bindgen/v0.39.0/LICENSE-MIT",
}.items():
 write(name,get(url,2_000_000))
 print("fetched",name,flush=True)
print("LICENSE_INPUTS_READY",flush=True)
