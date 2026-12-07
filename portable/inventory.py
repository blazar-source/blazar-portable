"""Bounded, read-only local compatibility inventory. No secrets or project scans."""
from __future__ import annotations
import json
import os
import platform
from pathlib import Path
import shutil
import subprocess

APPS = {"browser": ("chrome",), "blender": ("blender",), "reaper": ("reaper",),
        "hyper-v": ("hyper-v",), "sfx": ("ffmpeg",)}
def windows_probe():
    # Fixed CIM queries; no arbitrary PowerShell, network or software installation.
    script = r"""
$ErrorActionPreference='Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors
$sys=Get-CimInstance Win32_ComputerSystem | Select-Object TotalPhysicalMemory,HypervisorPresent
$gpu=@(Get-CimInstance Win32_VideoController | Select-Object -First 8 Name)
$os=Get-CimInstance Win32_OperatingSystem | Select-Object Caption
$feature='unknown'
$vm_access='not_checked'
try {
 $f=Get-CimInstance Win32_OptionalFeature -Filter "Name='Microsoft-Hyper-V-All'" -ErrorAction Stop
 if($null -ne $f){$feature=if($f.InstallState -eq 1){'present'}elseif($f.InstallState -eq 2 -or $f.InstallState -eq 3){'not_enabled'}else{'unknown'}}
} catch {}
if($feature -eq 'present'){
  try {
    if(Get-Command Get-VM -ErrorAction Stop){
      Get-VM -ErrorAction Stop | Out-Null
      $vm_access='accessible'
    }
  } catch { $vm_access='unavailable' }
}
[ordered]@{cpu=$cpu;memory_bytes=$sys.TotalPhysicalMemory;hypervisor_present=$sys.HypervisorPresent;gpus=$gpu;os=$os.Caption;hyper_v=$feature;hyper_v_access=$vm_access}|ConvertTo-Json -Depth 4 -Compress
"""
    root=os.environ.get("SystemRoot")
    if not root:
        return {}
    exe=Path(root)/"System32/WindowsPowerShell/v1.0/powershell.exe"
    try:
        result=subprocess.run([str(exe),"-NoProfile","-NonInteractive","-Command",script],
            capture_output=True,encoding="utf-8",errors="replace",timeout=12,check=True,
            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        if len(result.stdout)>32768:
            return {}
        value=json.loads(result.stdout)
        return value if isinstance(value,dict) else {}
    except (OSError,ValueError,subprocess.SubprocessError):
        return {}

def windows_programs():
    # Discover selected app names only; no registry paths or unrelated app list returned.
    import winreg
    found=set()
    candidates={"chrome":("google chrome",),"blender":("blender",),"reaper":("reaper",)}
    key=r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive in (winreg.HKEY_CURRENT_USER,winreg.HKEY_LOCAL_MACHINE):
        for view in (winreg.KEY_WOW64_32KEY,winreg.KEY_WOW64_64KEY):
            try:
                with winreg.OpenKey(hive,key,0,winreg.KEY_READ|view) as parent:
                    for i in range(min(winreg.QueryInfoKey(parent)[0],4096)):
                        try:
                            with winreg.OpenKey(parent,winreg.EnumKey(parent,i)) as item:
                                name=str(winreg.QueryValueEx(item,"DisplayName")[0]).lower()
                                for app, terms in candidates.items():
                                    if any(name==t or name.startswith(t+" ") or name.startswith(t+" (") for t in terms):
                                        found.add(app)
                        except OSError:
                            continue
            except OSError:
                continue
    # Common installation folders on fixed local drives; bounded one level,
    # never recursive scanning, no launching discovered programs.
    import ctypes
    drives=ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        drive=f"{chr(65+i)}:\\"
        if not drives & (1<<i) or ctypes.windll.kernel32.GetDriveTypeW(drive)!=3:
            continue
        for app, folder in (("blender","Blender"),("reaper","REAPER")):
            base=Path(drive)/folder
            try:
                if (base/(app+".exe")).is_file():
                    found.add(app)
                if base.is_dir():
                    from itertools import islice
                    for child in islice(base.iterdir(),64):
                        if child.is_dir() and not child.is_symlink() and (child/(app+".exe")).is_file():
                            found.add(app)
            except OSError:
                pass
    for app in ("chrome","blender","reaper","ffmpeg"):
        if shutil.which(app+".exe"):
            found.add(app)
    for key in ("ProgramFiles","ProgramFiles(x86)","LOCALAPPDATA"):
        base=os.environ.get(key)
        if base and (Path(base)/"Google/Chrome/Application/chrome.exe").is_file():
            found.add("chrome")
    return found

def collect():
    result={"system":platform.system(),"architecture":platform.machine(),
            "logical_cpus":os.cpu_count(),"cpu":None,"memory_bytes":None,"gpus":[],
            "programs":{},"hyper_v":"unknown","probe":"partial"}
    if os.name=="nt":
        raw=windows_probe()
        cpu=raw.get("cpu") or {}
        result.update(cpu=cpu.get("Name"),memory_bytes=raw.get("memory_bytes"),
            os_caption=raw.get("os"),hyper_v=raw.get("hyper_v","unknown"),
            hypervisor_present=raw.get("hypervisor_present"), hyper_v_access=raw.get("hyper_v_access","unknown"),
            gpus=[str(x.get("Name"))[:200] for x in raw.get("gpus",[]) if isinstance(x,dict) and x.get("Name")],
            probe="ok" if raw else "partial")
        found=windows_programs()
    else:
        found={x for x in ("chrome","blender","reaper","ffmpeg") if shutil.which(x)}
        if shutil.which("google-chrome") or shutil.which("chromium"):
            found.add("chrome")
        result["cpu"]=platform.processor() or None
        try:
            result["memory_bytes"]=os.sysconf("SC_PAGE_SIZE")*os.sysconf("SC_PHYS_PAGES")
        except (ValueError,OSError,AttributeError):
            pass
    result["programs"]={x:("detected" if x in found else "not_detected") for x in ("chrome","blender","reaper","ffmpeg")}
    return result

def compatibility(module, inventory):
    name=module["id"]
    system=inventory["system"]
    supported=any((system=="Windows" and x.startswith("Windows")) or
                  (system=="Linux" and x.startswith("Ubuntu")) for x in module["platforms"])
    if not supported:
        return "unsupported_os"
    if name=="hyper-v":
        if inventory["hyper_v"] == "present" and inventory.get("hyper_v_access") == "unavailable":
            return "dependency_access_unavailable"
        return inventory["hyper_v"]
    for app in APPS.get(name,()):
        if inventory["programs"].get(app)!="detected":
            return "dependency_not_detected"
    return "compatible" if module["state"]=="available" else "requirements_not_verified"
