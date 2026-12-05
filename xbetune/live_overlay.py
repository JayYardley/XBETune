"""Three-mode, bounded guest overlay mailbox.

Only command is host-owned. Applied mode and mask are guest-owned.
A command write is not evidence of rendering or acknowledgement.
"""
import struct
MODES=("none","basic","advanced")
def encode(mode):
    if type(mode)!=int or mode not in (0,1,2):raise ValueError("Choose None, Basic or Advanced")
    return struct.pack("<I",mode)
def decode(raw):
    if len(raw)!=12:raise ValueError("Invalid live overlay state")
    requested,applied,mask=struct.unpack("<III",raw)
    if requested not in (0,1,2,0xffffffff) or applied not in (0,1,2,0xffffffff) or mask not in (0,35,63):raise ValueError("Invalid live overlay values")
    if applied==0xffffffff or mask!={0:0,1:35,2:63}.get(applied):
        status="pending"
    else:status="applied" if requested in (applied,0xffffffff) else "pending"
    return {"requested_mode":None if requested==0xffffffff else requested,"applied_mode":None if applied==0xffffffff else applied,"status":status,"visible_pixels_verified":False}
