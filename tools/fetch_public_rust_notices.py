from pathlib import Path, PurePosixPath
import urllib.request,ssl,certifi,json,hashlib,tarfile,io,tomllib,concurrent.futures,collections,re
root=Path.cwd()
cache=root/"build"/"license-inputs"
out=cache/"rust-notices"
out.mkdir(exist_ok=True)
ctx=ssl.create_default_context(cafile=certifi.where())
def get(url,max_size=30_000_000):
 with urllib.request.urlopen(urllib.request.Request(url,headers={"User-Agent":"BLAZAR-redistribution-audit"}),context=ctx,timeout=25) as r:
  data=r.read(max_size+1)
 if len(data)>max_size:raise ValueError("Oversized public dependency")
 return data
packages={}
for f in cache.glob("*-Cargo.lock"):
 for p in tomllib.loads(f.read_text(encoding="utf-8"))["package"]:
  if p.get("source","").startswith("registry+"):
   key=(p["name"],p["version"])
   assert p.get("checksum") and (key not in packages or packages[key]==p["checksum"])
   packages[key]=p["checksum"]
def collect(item):
 (name,version),checksum=item
 data=get(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
 assert hashlib.sha256(data).hexdigest()==checksum,(name,version,"checksum")
 prefix=name+"-"+version+"/"
 files={}
 license=None
 license_file=None
 with tarfile.open(fileobj=io.BytesIO(data),mode="r:gz") as t:
  members=t.getmembers()
  m=next(x for x in members if x.name==prefix+"Cargo.toml")
  manifest=tomllib.loads(t.extractfile(m).read().decode())
  license=manifest.get("package",{}).get("license")
  license_file=manifest.get("package",{}).get("license-file")
  for m in members:
   if not m.isfile() or not m.name.startswith(prefix):continue
   rel=m.name[len(prefix):]
   leaf=PurePosixPath(rel).name.lower()
   if m.size>1_000_000:continue
   if re.match(r"^(?:licen[cs]e|copying|notice|copyright|unlicense|authors)(?:[_.-]|$)",leaf) or rel==license_file:
    if ".." in PurePosixPath(rel).parts or ":" in rel:raise ValueError("Unsafe member")
    files[rel]=t.extractfile(m).read()
  # Some dual-licensed crates express the copyright only in README.
  if not files:
   for m in members:
    if m.isfile() and m.name.startswith(prefix) and PurePosixPath(m.name).name.lower().startswith("readme") and m.size<200000:
     files[m.name[len(prefix):]]=t.extractfile(m).read()
 # Preserve individual crate notices unmodified. Keep directory structure.
 folder=out/(name+"-"+version)
 folder.mkdir(exist_ok=True)
 for rel,b in files.items():
  target=folder.joinpath(*PurePosixPath(rel).parts)
  target.parent.mkdir(parents=True,exist_ok=True)
  target.write_bytes(b)
 (folder/"CRATE-LICENSE-EXPRESSION.txt").write_text(f"{name} {version}\nLicense: {license}\nLicense file: {license_file}\nSource: https://crates.io/crates/{name}/{version}\n",encoding="utf-8")
 return {"name":name,"version":version,"license":license,"license_file":license_file,"notice_files":sorted(files),"sha256":checksum}
print("Conservative locked Rust dependencies:",len(packages),flush=True)
rows=[]
# Reuse the previously verified, unchanged lock entries and their exact
# archived notices. Only newly introduced dependency versions need fetching.
prior_path=cache/"rust-license-inventory.json"
prior={(r["name"],r["version"]):r for r in json.loads(prior_path.read_text(encoding="utf-8"))} if prior_path.exists() else {}
missing=[]
for key,checksum in sorted(packages.items()):
 row=prior.get(key)
 folder=out/(key[0]+"-"+key[1])
 if row and row["sha256"]==checksum and all((folder/n).is_file() for n in row["notice_files"]) and (folder/"CRATE-LICENSE-EXPRESSION.txt").is_file():
  rows.append(row)
 else:missing.append((key,checksum))
print("Reusing previously verified crate notices",len(rows),"new",len(missing),flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
 for row in pool.map(collect,missing):
  rows.append(row)
  if len(rows)%20==0:print("verified crate notices",len(rows),flush=True)
rows.sort(key=lambda r:(r["name"],r["version"]))
(cache/"rust-license-inventory.json").write_text(json.dumps(rows,indent=2),encoding="utf-8")
print("license expressions",dict(collections.Counter(r["license"] or "license-file" for r in rows)),flush=True)
print("without explicit license notice",[r["name"]+"-"+r["version"] for r in rows if not any(re.match(r"(?i)^(?:licen[cs]e|copying|notice|copyright|unlicense)",PurePosixPath(x).name) for x in r["notice_files"])],flush=True)
print("RUST_LICENSE_NOTICES_COLLECTED",flush=True)
