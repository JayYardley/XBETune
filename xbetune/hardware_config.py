"""Typed, per-XBE editable hardware declarations, never clock commands.

Zero denotes an unknown declaration. Timing mode 0 preserves original
timing; 1 requests correction for declared actual CPU Hz; 2 indicates
firmware already handles correction. No automatic detection is implied.
"""
from .patch_config import ConfigError
from .cpu_compat import plan
FIELDS=("cpu_hz","ram_mb","gpu_hz","timing_mode")
PATCH_ID="hardware-profile"

def validate(values):
    if not isinstance(values,dict) or set(values)!=set(FIELDS) or any(type(values[k])!=int for k in FIELDS):
        raise ConfigError("Hardware profile requires four integer fields")
    cpu,ram,gpu,mode=(values[k] for k in FIELDS)
    if cpu!=0 and not 100000000<=cpu<=2000000000:raise ConfigError("Invalid declared CPU Hz")
    if ram not in (0,64,128,256):raise ConfigError("Invalid declared RAM")
    if gpu!=0 and not 100000000<=gpu<=1000000000:raise ConfigError("Invalid declared GPU Hz")
    if mode not in (0,1,2) or (mode==1 and cpu==0):raise ConfigError("Timing correction requires a declared CPU Hz")
    return {k:values[k] for k in FIELDS}

def defaults(hardware):
    p=plan(hardware)
    ram=hardware.get("ram_mb")
    return validate({"cpu_hz":p["target_timing_hz"] or 0,
                     "ram_mb":ram if type(ram)==int and ram in (64,128,256) else 0,
                     "gpu_hz":0,"timing_mode":int(p["timing_correction_recommended"])})

def section_for(path,source,ini_name):
    from .runtime_config import descriptor
    return descriptor(path,source,PATCH_ID,ini_name)["section"]

def render_values(p,rows,ini_name,default,overrides=None):
    default=validate(default)
    if overrides is None:overrides={}
    if not isinstance(overrides,dict):raise ConfigError("Invalid hardware overrides")
    names={section_for(row["path"],row["source_sha256"],ini_name) for row in rows}
    if set(overrides)-names:raise ConfigError("Hardware override does not identify an inventoried XBE")
    for name in sorted(names):
        if name in p:raise ConfigError("Reserved hardware profile section conflicts with patch identity")
        values=validate(overrides.get(name,default))
        p[name]={k:str(v) for k,v in values.items()}
        p[name]["application"]="declaration_only"
        p[name]["runtime_consumer"]="not_installed"
    return p

def read_values(data,section):
    """Host editor reads an exact scoped record, not inherited defaults."""
    from .patch_config import parser
    import configparser,re
    if len(data)>256*1024:raise ConfigError("Hardware INI exceeds runtime reader limit")
    try:
        p=parser();p.read_string(data.decode("ascii"))
        if p.defaults() or section not in p:raise ConfigError("Missing exact hardware section")
        s=p[section]
        if any(not re.fullmatch(r"[0-9]{1,10}",s[k]) for k in FIELDS):raise ConfigError("Invalid hardware value")
        return validate({k:int(s[k]) for k in FIELDS})
    except (UnicodeError,configparser.Error,KeyError) as exc:raise ConfigError("Invalid hardware INI") from exc

def revised_copy(source_dir,descriptor,rows,destination,overrides):
    """Create a separately hashed INI revision, never silently reseal a test.

    Only hardware fields may change. The caller must establish a new
    test artifact and report identity before using it in a session.
    """
    from pathlib import Path
    from . import patch_config as C
    if descriptor.get("runtime_contract")!=2:raise ConfigError("Hardware contract v2 required")
    C.verify(source_dir,descriptor,rows)
    default=validate(descriptor["hardware_defaults"])
    if not isinstance(overrides,dict):raise ConfigError("Invalid hardware overrides")
    merged={**descriptor.get("hardware_overrides",{}),**{k:validate(v) for k,v in overrides.items()}}
    data=C.render(rows,descriptor["name"],hardware_defaults=default,hardware_overrides=merged)
    dest=Path(destination)
    if dest.resolve()==Path(source_dir).resolve():raise ConfigError("Create a separate configuration revision")
    dest.mkdir(parents=True,exist_ok=False)
    try:
        import json,hashlib
        new={**descriptor,"sha256":hashlib.sha256(data).hexdigest(),"hardware_overrides":merged}
        (dest/new["name"]).write_bytes(data)
        (dest/"configuration-revision.json").write_text(json.dumps({"configuration":new,"parent_ini_sha256":descriptor["sha256"],"requires_new_test_artifact":True},indent=2),encoding="utf-8")
        return new
    except BaseException:
        import shutil
        shutil.rmtree(dest);raise
