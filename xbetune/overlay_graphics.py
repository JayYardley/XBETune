"""Experimental numeric overlay via a verified six-stack-argument Clear routine.

All geometry and machine code are generated locally. Requires confirmed
render-target, coordinate, flags and calling conventions; no generic auto-hook.
"""
import struct
from .runtime_graphics import Code, u32, _space, _rel32
from .patch import Recipe, PatchError

# Each digit is constructed from independent rectangle geometry.
DIGITS=("abcdef","bc","abged","abgcd","fgbc","afgcd","afgecd","abc","abcdefg","abfgcd","g")
ENTRY=4+7*16

def glyph_rects(digit,x,y,scale):
    if not 0<=digit<=10 or not 1<=scale<=4:
        raise ValueError("Invalid glyph or scale")
    segments={"a":(1,0,7,1),"b":(7,1,8,6),"c":(7,7,8,12),"d":(1,12,7,13),
              "e":(0,7,1,12),"f":(0,1,1,6),"g":(1,6,7,7)}
    return [(x+a*scale,y+b*scale,x+c*scale,y+d*scale)
            for key,(a,b,c,d) in segments.items() if key in DIGITS[digit]]

def glyph_entry(digit,x,y,scale):
    rects=glyph_rects(digit,x,y,scale)
    return u32(len(rects))+b"".join(struct.pack("<4i",*r) for r in rects)+bytes((7-len(rects))*16)

# Original compact pixel lettering; labels are drawn as horizontal runs.
LETTERS={"C":("011","100","100","100","011"),"L":("100","100","100","100","111"),"X":("101","101","010","101","101"),"B":("110","101","110","101","110"),"T":("111","010","010","010","010"),
         "F":("111","100","110","100","100"),"P":("110","101","110","100","100"),"S":("011","100","010","001","110"),
         "M":("101","111","111","101","101"),"I":("111","010","010","010","111"),
         "N":("101","111","111","111","101"),"R":("110","101","110","101","101"),
         "A":("010","101","111","101","101"),"E":("111","100","110","100","111"),
         "U":("101","101","101","101","111")}
STRIP_WIDTH=96
STRIP_HEIGHT=22
def label_rects(text,x,y,s):
    out=[]
    for i,ch in enumerate(text):
        for j,line in enumerate(LETTERS[ch]):
            k=0
            while k<len(line):
                if line[k]=="0":k+=1;continue
                start=k
                while k<len(line) and line[k]=="1":k+=1
                out.append((x+(i*4+start)*s,y+j*s,x+(i*4+k)*s,y+(j+1)*s))
    return out

def strip_labels(x,y,scale):
    return (label_rects("XBETUNE",x+2*scale,y+9*scale,scale)
            +label_rects("FPS",x+34*scale,y+scale,scale)
            +label_rects("MINRAM",x+65*scale,y+scale,scale))

def digit_origin(x,y,scale,row,col):
    return x+(34+31*row+10*col)*scale,y+8*scale

def overlay_blob(cave,target,clear,qpc,qpf,state,minimum_pages,x,y,scale,flags):
    """One call per displayed frame; low tick delta modulo 2^32.
    Branded XBETUNE strip: amber FPS and cyan minimum free RAM in MiB.
    Only foreground glyph pixels are drawn. Clear cannot alpha-blend a panel.
    Memory row reads verified separate telemetry, 0xffffffff displays dashes.
    """
    if not 0<flags<=0xffffffff or not 1<=scale<=4 or min(x,y)<0:
        raise PatchError("Invalid overlay settings")
    c=Code(cave)
    c.emit(b"\x9c\x60") # flags, integer registers
    # Frequency is stable over the supported session. Cache it in the previous
    # initialization DWORD, saving one kernel query per frame after startup.
    c.emit(b"\x8b\x1d"+u32(state+12)+b"\x85\xdb")
    c.jump(b"\x0f\x85","have_frequency")
    c.emit(b"\xff\x15"+u32(qpf)+b"\x85\xd2")
    c.jump(b"\x0f\x85","draw")
    c.emit(b"\x85\xc0")
    c.jump(b"\x0f\x84","draw")
    c.emit(b"\x89\xc3\xff\x15"+u32(qpc))
    c.emit(b"\xa3"+u32(state)+b"\x89\x1d"+u32(state+12))
    c.jump(b"\xe9","draw")
    c.label("have_frequency")
    c.emit(b"\xff\x15"+u32(qpc))
    c.label("sample")
    c.emit(b"\xff\x05"+u32(state+4)+b"\x89\xc6\x2b\x05"+u32(state)+b"\x39\xd8")
    c.jump(b"\x0f\x82","draw")
    c.emit(b"\x89\xc1\xa1"+u32(state+4)+b"\xf7\xe3\x39\xca")
    c.jump(b"\x0f\x83","clamp")
    c.emit(b"\xf7\xf1\x3d"+u32(999))
    c.jump(b"\x0f\x86","record")
    c.label("clamp"); c.emit(b"\xb8"+u32(999))
    c.label("record")
    c.emit(b"\xa3"+u32(state+8)+b"\x89\x35"+u32(state)+b"\xc7\x05"+u32(state+4)+u32(0))
    c.label("draw")
    absolute=[]
    static=[]
    def clear_rects(rects,color):
        c.emit(b"\x6a\x00\x6a\x00\x68"+u32(color)+b"\x68"+u32(flags)+b"\x68")
        static.append((len(c.data),rects));c.emit(bytes(4))
        c.emit(b"\x68"+u32(len(rects))+b"\xe8"+_rel32(cave+len(c.data)+5,clear))
    # Do not clear a background rectangle: preserve the scene between glyphs.
    clear_rects(strip_labels(x,y,scale),0xffe2e9f1)
    for row,(source,color,pages) in enumerate(((state+8,0xffffb347,False),(minimum_pages,0xff54d9df,True))):
        for col,divisor in enumerate((100,10,1)):
            tag=f"{row}_{col}"
            c.emit(b"\xa1"+u32(source)+b"\x83\xf8\xff")
            c.jump(b"\x0f\x84","dash"+tag)
            if pages:c.emit(b"\xc1\xe8\x08")
            c.emit(b"\x3d"+u32(999))
            c.jump(b"\x0f\x86","number"+tag)
            c.emit(b"\xb8"+u32(999))
            c.label("number"+tag)
            c.emit(b"\x31\xd2\xb9"+u32(divisor)+b"\xf7\xf1")
            if divisor!=100:
                c.emit(b"\x31\xd2\xb9"+u32(10)+b"\xf7\xf1\x89\xd0")
            c.jump(b"\xe9","glyph"+tag)
            c.label("dash"+tag); c.emit(b"\xb8"+u32(10))
            c.label("glyph"+tag)
            c.emit(b"\x6b\xc0"+bytes([ENTRY])+b"\x05")
            absolute.append((len(c.data),row,col)); c.emit(bytes(4))
            # Clear(Count, rects, flags, color, Z, stencil), stdcall.
            c.emit(b"\x6a\x00\x6a\x00\x68"+u32(color)+b"\x68"+u32(flags)+b"\x8d\x50\x04\x52\xff\x30")
            c.emit(b"\xe8"+_rel32(cave+len(c.data),clear))
    c.emit(b"\x61\x9d")
    c.emit(b"\xe9"+_rel32(cave+len(c.data),target))
    instructions=len(c.data)
    result=bytearray(c.finish())
    for off,row,col in absolute:
        struct.pack_into("<I",result,off,cave+len(result))
        for digit in range(11):
            result.extend(glyph_entry(digit,*digit_origin(x,y,scale,row,col),scale))
    for off,rects in static:
        struct.pack_into("<I",result,off,cave+len(result))
        result.extend(b"".join(struct.pack("<4i",*r) for r in rects))
    return bytes(result),instructions

def overlay_recipes(xbe,analysis,call,cave,state,clear,minimum_pages,x,y,scale,flags,width,height):
    if x<0 or y<0 or x+STRIP_WIDTH*scale>width or y+STRIP_HEIGHT*scale>height:
        raise PatchError("Overlay lies outside verified render target")
    imports={}
    for ordinal in (126,127):
        slots=[va for va,o in xbe.kernel_imports.items() if o==ordinal]
        if len(slots)!=1:
            raise PatchError("Requires existing unique performance-counter and frequency imports")
        imports[ordinal]=slots[0]
    old=_space(xbe,call,5,executable=True)
    if old[0]!=0xe8 or not any(a==call and n==5 and m=="call" for a,n,m,_ in analysis.disasm_function(call)):
        raise PatchError("Select a verified direct CALL immediately before presentation")
    target=call+5+struct.unpack_from("<i",old,1)[0]
    _space(xbe,target,1,executable=True); _space(xbe,clear,1,executable=True)
    if clear==target or clear not in analysis.funcs:
        raise PatchError("Clear must be a separate discovered function entry")
    # Only the specific six-argument stdcall form is supported.
    if not any(m=="ret" and ops.strip().lower() in ("0x18","24") for _,_,m,ops in analysis.disasm_function(clear)):
        raise PatchError("Clear routine lacks verified RET 24 stack cleanup")
    if state%4 or minimum_pages%4:
        raise PatchError("Telemetry fields must be four-byte aligned")
    _space(xbe,minimum_pages,4,writable=True)
    payload,_=overlay_blob(cave,target,clear,imports[126],imports[127],state,minimum_pages,x,y,scale,flags)
    pad=_space(xbe,cave,len(payload),executable=True)
    data=_space(xbe,state,16,writable=True)
    if pad[0] not in (0,0x90,0xcc) or pad!=bytes([pad[0]])*len(pad) or data!=bytes(16):
        raise PatchError("Requires unused uniform executable padding and 16 writable zero bytes")
    spans=[(call,5),(cave,len(payload)),(state,16),(minimum_pages,4)]
    for i,(a,n) in enumerate(spans):
        for b,m in spans[i+1:]:
            if a<b+m and b<a+n:raise PatchError("Selected spans overlap")
    for va,n in spans[1:3]:
        if any(va<f.va+f.size and f.va<va+n for f in analysis.funcs.values()) or any(va<=a<va+n for a in (clear,target)):
            raise PatchError("Storage intersects discovered executable code")
        if (any(va<=ref<va+n for ref in analysis.xrefs) or any(va<=ref<va+n for ref in getattr(analysis,"branch_destinations",()))
                or any(va<slot+4 and slot<va+n for slot in xbe.kernel_imports) or va<=xbe.entry_point<va+n):
            raise PatchError("Storage has a known reference or overlaps a thunk")
    key=f"overlay-{call:x}"
    data_recipe=Recipe(key+"-data","Initialize unmeasured FPS sentinel",state,data,bytes(8)+u32(0xffffffff)+bytes(4),category="diagnostics")
    payload_recipe=Recipe(key+"-code","Draw generated numeric glyphs and sample frame rate",cave,pad,payload,category="diagnostics",depends_on=[data_recipe.id])
    hook=Recipe(key+"-hook","Render overlay before original call",call,old,b"\xe8"+_rel32(call,cave),category="diagnostics",depends_on=[payload_recipe.id])
    return [data_recipe,payload_recipe,hook]
