"""Single allocation contract for diagnostic code and data.

The backend appends RX and RW sections, never hunts for storage in existing
game code. Original mappings and section bodies must survive unchanged.
"""
import copy
from . import xploder_adapter as X
from .xbe import Xbe
from .patch import PatchError

def mapping(s):return (s.name,s.flags,s.vaddr,s.vsize,s.raw_addr,s.raw_size)
def allocate(path,original,parts,helper=None,*,runner=None,stopped=lambda:False,capacity=32768):
    raw,e,j=X.shared_workspace(path,parts,helper,runner=runner,stopped=stopped,capacity=capacity)
    if stopped() or X.restore(raw,j)!=bytes(original.data):raise PatchError("Diagnostic workspace source identity differs")
    parent=Xbe(raw);X.validate(parent)
    if parent.num_sections!=original.num_sections+2 or [mapping(s) for s in parent.sections[:-2]]!=[mapping(s) for s in original.sections]:
        raise PatchError("Diagnostic workspace changed original mappings")
    if (parent.entry_point!=original.entry_point or parent.kernel_imports!=original.kernel_imports
        or parent.cert!=original.cert or parent.libs!=original.libs
        or any(parent.section_bytes(s)!=original.section_bytes(t) for s,t in zip(parent.sections,original.sections))):
        raise PatchError("Diagnostic workspace changed existing code, data or imports")
    code,data=parent.sections[-2:]
    if (code.name,code.flags,data.name,data.flags)!=(".xbtcod",6,".xbtdat",3) or code.raw_size+data.raw_size!=capacity:
        raise PatchError("Diagnostic workspace permissions or size differ")
    return parent,e,j

def rebase_analysis(res,original,parent):
    # Only valid after allocate's exact unchanged-body/mapping verification.
    # No new symbols or instructions are introduced by zero-filled sections.
    if res.xbe.sha256()!=original.sha256():raise PatchError("Workspace analysis source differs")
    r=copy.copy(res);r.xbe=parent
    return r
