"""Generate xbetune/d3d_sigs.json from an XDK-style header (xbox.h): function name -> calling convention + params.
Usage: python tools/gen_sigs.py path/to/xbox.h"""
import json, re, sys, os

src = open(sys.argv[1], encoding="utf-8", errors="replace").read()
rx = re.compile(r"(?:^|\n)[ \t]*[\w \t\*]+?__(stdcall|fastcall|cdecl)[ \t]+(\w+)\s*\(([^;{}]*?)\)\s*;", re.S)
out = {}
for m in rx.finditer(src):
    conv, name, args = m.groups()
    if not name.startswith(("D3DDevice_", "Direct3D_", "D3D_", "XGet", "Xapi")):
        continue
    args = " ".join(args.split())
    params = []
    if args and args != "void":
        for a in args.split(","):
            a = a.strip()
            mm = re.match(r"(.+?)(\w+)(\[\d*\])?$", a)
            params.append({"type": (mm.group(1).strip() if mm else a), "name": (mm.group(2) if mm else "?")})
    out[name] = {"conv": conv, "params": params}
dst = os.path.join(os.path.dirname(__file__), "..", "xbetune", "d3d_sigs.json")
json.dump(out, open(dst, "w"), indent=0, sort_keys=True)
print(len(out), "signatures ->", os.path.abspath(dst))
for k in ("Direct3D_CreateDevice", "Direct3D_CreateDevice_16", "D3DDevice_SetViewport", "D3DDevice_Reset", "D3DDevice_SetRenderTarget"):
    print(k, [(p["type"], p["name"]) for p in out.get(k, {}).get("params", [])])
