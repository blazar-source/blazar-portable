"""Assemble the Windows R3 binary redistribution notices.

Inputs are the exact audited build interpreter's installed metadata, the
official CPython binary and license inputs, checksum-verified Cargo crates,
the verified browser payload and the audited NSIS distribution.
No user data or personal paths appear in the generated distribution.
"""
from pathlib import Path, PurePosixPath
import tomllib
import argparse, hashlib, importlib.metadata as md, json, os, re, shutil, tarfile, zipfile, sys

ROOT=Path.cwd()
BUNDLE=ROOT/"dist/BLAZAR-Portable"
CACHE=ROOT/"build/license-inputs"
PKG_NAMES=(
 "annotated-types","anyio","attrs","certifi","click","h11","httpcore","httpx",
 "httpx-sse","idna","jsonschema","jsonschema-specifications","mcp","pillow",
 "pydantic","pydantic-core","pydantic-settings","python-dotenv","python-multipart",
 "pywin32","pywinpty","referencing","rpds-py","sse-starlette","starlette",
 "typing-extensions","typing-inspection","uvicorn","pyinstaller","pyinstaller-hooks-contrib",
)
def sha(b):return hashlib.sha256(b).hexdigest()
def text(b):
 for encoding in ("utf-8-sig","utf-8","cp1252"):
  try:return b.decode(encoding)
  except UnicodeDecodeError:pass
 raise ValueError("Non-text license file")
def main():
 parser=argparse.ArgumentParser(description=__doc__)
 parser.add_argument("--nsis-copying",type=Path,required=True)
 args=parser.parse_args()
 from PyInstaller.archive.readers import CArchiveReader
 from tools.public_windows_payload import system_runtime
 names=("python311.dll","VCRUNTIME140.dll","VCRUNTIME140_1.dll","libcrypto-3.dll","libssl-3.dll","libffi-8.dll")
 rec=CArchiveReader(str(BUNDLE/"BLAZAR-Portable-Recovery.exe"))
 for p in BUNDLE.rglob("*"):
  leaf=p.name.lower()
  if p.is_file() and (system_runtime(p.name) or (leaf.startswith("mfc") and leaf.endswith(".dll")) or leaf in {"win32ui.pyd","win32uiole.pyd"}):
   raise ValueError("Prohibited unnecessary system binary: "+leaf)
 for path in rec.toc:
  leaf=PurePosixPath(path.replace("\\","/")).name.lower()
  assert not system_runtime(leaf) and not (leaf.startswith("mfc") and leaf.endswith(".dll")) and leaf not in {"win32ui.pyd","win32uiole.pyd"},leaf
 official=zipfile.ZipFile(CACHE/"python-3.11.9-embed-amd64.zip")
 keys={n.lower():n for n in official.namelist()}
 orig=[]
 for n in names:
  original=official.read(keys[n.lower()])
  assert (BUNDLE/"_internal"/n).read_bytes()==original==rec.extract(next(k for k in rec.toc if k.lower()==n.lower())),n
  orig.append({"file":n,"sha256":sha(original),"source":"CPython official Windows x64 embeddable distribution, 3.11.9"})
 sections=[]
 inventory=[]
 def add(component,label,blob,source):
  if not blob:raise ValueError("Empty notice: "+label)
  value=text(blob)
  sections.append("\n"+"="*74+"\n"+component+" | "+label+"\nSource: "+source+"\n"+"="*74+"\n"+value.rstrip()+"\n")
  return {"notice":label,"source":source,"sha256":sha(blob)}
 def addfile(component,path,source):
  return add(component,path.name,path.read_bytes(),source)
 for n,source in (
 ("CPython-3.11.9-LICENSE.txt","https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip"),
 ("CPython-license-doc.rst","https://github.com/python/cpython/blob/v3.11.9/Doc/license.rst"),
 ("OpenSSL-LICENSE.txt","https://github.com/openssl/openssl/blob/openssl-3.0.13/LICENSE.txt"),
 ("Expat-COPYING.txt","https://github.com/libexpat/libexpat/tree/R_2_6_0/expat"),
 ("zlib-LICENSE.txt","https://github.com/madler/zlib/blob/v1.3.1/LICENSE"),
 ("xz-COPYING.txt","https://github.com/python/cpython-source-deps/tree/xz-5.2.5"),
 ):
  inventory.append({"component":"CPython runtime dependency","notices":[addfile("CPython runtime dependency",CACHE/n,source)]})
 # CPython docs include original libmpdec, libffi and other incorporated licenses.
 for package in PKG_NAMES:
  d=md.distribution(package)
  comp=f"{d.metadata['Name']} {d.version}"
  source=f"https://pypi.org/project/{d.metadata['Name']}/{d.version}/"
  licenses=[]
  for file in sorted(d.files or [],key=str):
   rel=PurePosixPath(str(file).replace("\\","/"))
   if ".." in rel.parts or rel.is_absolute() or rel.suffix.lower() in (".py",".pyc",".pyd",".dll",".exe"):continue
   if re.match(r"(?i)^(?:licen[cs]e|copying|notice|copyright|unlicense|authors)(?:[_.-]|$)",rel.name):
    path=d.locate_file(file)
    if path.is_file() and path.stat().st_size<=2_000_000:
     licenses.append(add(comp,str(rel),path.read_bytes(),source))
  if not licenses:raise ValueError("No exact installed license for "+comp)
  inventory.append({"component":comp,"license_expression":d.metadata.get("License-Expression"),"notices":licenses})
 inventory.append({"component":"Node.js 24.21.0","notices":[addfile("Node.js 24.21.0",BUNDLE/"_internal/portable/browser_payload/node-LICENSE.txt","https://nodejs.org/dist/v24.21.0/")]})
 with tarfile.open(BUNDLE/"_internal/portable/browser_payload/playwright-core.tgz","r:gz") as t:
  notices=[]
  for m in t.getmembers():
   if m.isfile() and re.search(r"(?i)(?:license|notice|copying)",PurePosixPath(m.name).name) and m.size<2_000_000:
    notices.append(add("Playwright Core 1.64.1",m.name,t.extractfile(m).read(),"https://www.npmjs.com/package/playwright-core/v/1.64.1"))
  assert len(notices)>=3
  inventory.append({"component":"Playwright Core 1.64.1","notices":notices})
 nsis=args.nsis_copying.resolve(strict=True)
 inventory.append({"component":"NSIS 3.13 (zlib compressor, stock installer components)","notices":[addfile("NSIS 3.13",nsis,"https://nsis.sourceforge.io/License")]})
 inventory.append({"component":"CursorTouch Windows-MCP 0.9.1 (optional downloaded component)","notices":[addfile("CursorTouch Windows-MCP 0.9.1",BUNDLE/"_internal/portable/computer_use_payload/Windows-MCP-LICENSE.txt","https://github.com/CursorTouch/Windows-MCP/tree/v0.9.1")]})
 pty=ROOT/"build/pty-license-inputs"
 wheel=pty/"pywinpty-3.1.2-cp311-cp311-win_amd64.whl"
 assert sha(wheel.read_bytes())=="a58997fa8519694725dca4a297aa7bebada3675263742cfb12fbc5eb09d466e7"
 binary_hashes={}
 with zipfile.ZipFile(wheel) as z:
  for member in ("conpty.dll","OpenConsole.exe","winpty.dll","winpty-agent.exe","_winpty.cp311-win_amd64.pyd"):
   b=z.read("winpty/"+member)
   assert (BUNDLE/"_internal/winpty"/member).read_bytes()==b,member
   binary_hashes[member]=sha(b)
 nuget=pty/"microsoft.windows.console.conpty.1.25.260930003.nupkg"
 assert sha(nuget.read_bytes())=="02b07b349af66d801159bdf9e440d4a1ce78bb951f37fc8609731665afdae7ee"
 comp="Microsoft.Windows.Console.ConPTY 1.25.260930003"
 source="https://www.nuget.org/packages/Microsoft.Windows.Console.ConPTY/1.25.260930003"
 with zipfile.ZipFile(nuget) as z:
  nuspec=z.read(next(n for n in z.namelist() if n.lower().endswith(".nuspec")))
  for name in ("conpty.dll","OpenConsole.exe"):
   assert binary_hashes[name] in {sha(z.read(n)) for n in z.namelist() if PurePosixPath(n).name.lower()==name.lower()}
  notices=[add(comp,"Original NuGet metadata",nuspec,source),
           addfile(comp,pty/"Microsoft-Terminal-LICENSE.txt","https://github.com/microsoft/terminal/blob/main/LICENSE")]
 inventory.append({"component":comp,"license_expression":"MIT","package_sha256":sha(nuget.read_bytes()),"binary_sha256":{n:binary_hashes[n] for n in ("conpty.dll","OpenConsole.exe")},"notices":notices})
 provenance=json.loads((pty/"winpty-conda-provenance.json").read_text(encoding="utf-8"))
 assert provenance["sha256"]=="e3f7a6759d154445b320e7a4d87445e783946fa39f7f3740033d36b2011e7d52"
 assert sha((pty/PurePosixPath(provenance["package"]).name).read_bytes())==provenance["sha256"]
 assert provenance["matched_binaries"]=={n:binary_hashes[n] for n in ("winpty.dll","winpty-agent.exe")}
 comp="WinPTY 0.4.3 (conda-forge build h57928b3_5)"
 source="https://anaconda.org/conda-forge/winpty"
 notices=[addfile(comp,p,source) for p in sorted((pty/"winpty-notices").rglob("*")) if p.is_file()]
 assert notices
 inventory.append({"component":comp,"package_sha256":provenance["sha256"],"binary_sha256":provenance["matched_binaries"],"notices":notices})
 crates=json.loads((CACHE/"rust-license-inventory.json").read_text(encoding="utf-8"))
 locked={}
 for lock in CACHE.glob("*-Cargo.lock"):
  for dep in tomllib.loads(lock.read_text(encoding="utf-8"))["package"]:
   if dep.get("source","").startswith("registry+"):
    key=(dep["name"],dep["version"])
    assert key not in locked or locked[key]==dep["checksum"]
    locked[key]=dep["checksum"]
 assert len(crates)==len(locked) and {(c["name"],c["version"]):c["sha256"] for c in crates}==locked
 for c in crates:
  name,version=c["name"],c["version"]
  folder=CACHE/"rust-notices"/(name+"-"+version)
  comp=f"Rust crate {name} {version}"
  source=f"https://crates.io/crates/{name}/{version}"
  notices=[]
  for p in sorted(folder.rglob("*")):
   if p.is_file():notices.append(add(comp,p.relative_to(folder).as_posix(),p.read_bytes(),source))
  # r-efi AUTHORS contains the MIT grant; wit-bindgen-rt is WASM-target
  # support, not linked to this Windows binary; include exact MIT text
  # from upstream tag conservatively.
  if name=="wit-bindgen-rt" and version=="0.39.0":
   notices.append(addfile(comp,CACHE/"wit-bindgen-rt-LICENSE-MIT.txt","https://github.com/bytecodealliance/wit-bindgen/tree/v0.39.0"))
  assert notices
  inventory.append({"component":comp,"license_expression":c["license"],"crate_sha256":c["sha256"],"notices":notices})
 # Include unmodified source for the MPL-licensed certifi component.
 source_folder=BUNDLE/"THIRD_PARTY_SOURCE"
 source_folder.mkdir(exist_ok=True)
 src=CACHE/"certifi-2026.11.20.tar.gz"
 shutil.copyfile(src,source_folder/src.name)
 # Public scope and notices; conservative Rust lock inventory includes
 # build/dev/other-platform entries and does not assert all are linked.
 intro="""BLAZAR Portable R5 — THIRD PARTY NOTICES
BLAZAR-authored code: PolyForm Noncommercial License 1.0.0 (LICENSE, NOTICE).
Third-party components retain their own licenses. The BLAZAR license
does not restrict rights granted by those licenses.

CPython 3.11.9 Windows x64 and its unmodified bundled Microsoft runtime
are from the official Python distribution. Windows 10/11 supplies UCRT;
no system-directory UCRT/APISet or MFC DLL is redistributed here.
Microsoft Distributable Code: see the CPython Additional Conditions,
BINARY_TERMS.txt, and Microsoft's license terms:
https://visualstudio.microsoft.com/license-terms/vs2022-cruntime/
https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files
PyInstaller 6.16.0's distribution exception applies to generated bundles;
PyInstaller itself is unmodified. NSIS uses its stock zlib compressor.
The Rust notices conservatively cover the source releases' complete
Cargo.lock graphs, including entries not linked on Windows. The
original certifi MPL-2.0 source archive is in THIRD_PARTY_SOURCE;
upstream source is also available at:
https://pypi.org/project/certifi/2026.11.20/
https://github.com/certifi/python-certifi
License inventory: THIRD_PARTY_COMPONENTS.json.
"""
 (BUNDLE/"THIRD_PARTY_NOTICES.txt").write_text(intro+"".join(sections),encoding="utf-8",newline="\n")
 (BUNDLE/"THIRD_PARTY_COMPONENTS.json").write_text(json.dumps({"scope":"Windows x64 R5; conservative build and Cargo.lock notice inventory","cpython_original_binary_hashes":orig,"certifi_source":{"file":src.name,"sha256":sha(src.read_bytes())},"components":inventory},indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
 print("PUBLIC_NOTICE_COLLECTION_PASS",len(inventory),"sections",len(sections),"bytes",(BUNDLE/"THIRD_PARTY_NOTICES.txt").stat().st_size)
if __name__=="__main__":main()
