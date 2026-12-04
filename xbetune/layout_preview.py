"""Read-only layout evidence and edits to existing manual viewport plan rows.

No new byte-writing path. Canvas associations are hypotheses until observed.
Do not invent X/Y pairs from unrelated screen-float findings.
"""
from dataclasses import dataclass
from .screen_space import _size, viewport_aspect
from .viewport_mapping import _rect
from .plan import _dims, plan_problems

@dataclass(frozen=True)
class LayoutItem:
    label: str
    canvas: tuple
    rect: tuple
    row_id: str | None = None
    canvas_row_id: str | None = None

def collect(res,rows):
    """One viewport at a time, with explicit candidate canvas associations."""
    if res is None:return []
    by_finding={r.finding_id:r for r in rows if r.kind=="viewport"}
    canvases=[]
    for r in rows:
        if r.kind!="backbuffer":continue
        f=next((f for f in res.findings if f.id==r.finding_id),None)
        if f and f.data.get("linked"):
            try:canvases.append((_size(_dims(r.current)),r.id))
            except ValueError:continue
    # Keep read-only evidence even when no editable backbuffer was discovered.
    for f in res.findings:
        if f.category=="resolution_setup" and f.data.get("linked"):
            try:
                size=_size((f.data.get("width"),f.data.get("height")))
            except ValueError:continue
            if not any(c==size for c,_ in canvases):canvases.append((size,None))
    out=[]
    for f in res.findings:
        if f.category!="viewport_setup" or not f.data.get("linked"):continue
        o=f.data.get("origin")
        if not isinstance(o,(list,tuple)) or len(o)!=2:continue
        try:rect=_rect((*o,f.data.get("width"),f.data.get("height")))
        except ValueError:continue
        row=by_finding.get(f.id)
        for canvas,canvas_id in canvases:
            if rect[0]+rect[2]>canvas[0] or rect[1]+rect[3]>canvas[1]:continue
            out.append(LayoutItem(f"Viewport · {rect[2]}×{rect[3]} · canvas {canvas[0]}×{canvas[1]} · {f.va:#x}",
                                  canvas,rect,row.id if row and row.editable else None,canvas_id))
            if len(out)>=128:return out
    for f in res.findings:
        if f.category!="viewport_layout_table":continue
        for g in f.data.get("layouts",[]):
            for i,rect in enumerate(g.get("viewports",[])):
                try:
                    canvas=_size(f.data["canvas"]);rect=_rect(rect)
                    viewport_aspect(canvas,rect,4/3)
                except (KeyError,ValueError):continue
                out.append(LayoutItem(f"Multi-view · {len(g['viewports'])} views · #{i+1} (read-only)",canvas,rect))
                if len(out)>=128:return out
    # Candidate float records are schematic read-only leads, never
    # automatically editable viewport rows. Keep exact integer geometry
    # only in this existing integer-coordinate editor.
    for f in res.findings:
        if f.category!="float_layout_table":continue
        try:canvas=_size(f.data["canvas"])
        except (KeyError,ValueError):continue
        for i,record in enumerate(f.data.get("records",[])):
            for kind,values in sorted(record.get("geometry",{}).items()):
                if kind not in ("xywh","ltrb") or len(values)!=4 or not all(type(v) in (int,float) and float(v).is_integer() for v in values):continue
                try:
                    rect=_rect(tuple(int(v) for v in values))
                    viewport_aspect(canvas,rect,4/3)
                except ValueError:continue
                out.append(LayoutItem(f"Float record #{i+1} · {kind.upper()} hypothesis · {record['record_va']:#x} (read-only)",canvas,rect))
                if len(out)>=128:return out
    return out

def target(item,rows):
    """Show selected plan values, not guessed preset dimensions."""
    r=next((r for r in rows if r.id==item.canvas_row_id),None)
    canvas=_size(_dims(r.proposed)) if r and r.include else item.canvas
    r=next((r for r in rows if r.id==item.row_id),None)
    wh=_size(_dims(r.proposed)) if r and r.include else item.rect[2:]
    return canvas,(*item.rect[:2],*wh)

def validate_extent(canvas,rect):
    viewport_aspect(canvas,rect,4/3)

def stage_size(item,rows,wh):
    """Edit the existing row only; never implicitly enable a linked group."""
    r=next((r for r in rows if r.id==item.row_id),None)
    if r is None or not r.editable or not r.include or r.kind!="viewport":
        raise ValueError("Select this viewport's patch row in Manual tools first.")
    canvas,_=target(item,rows)
    w,h=_size(wh)
    validate_extent(canvas,(*item.rect[:2],w,h))
    old=r.proposed
    try:
        r.proposed=f"{w}x{h}"
        errors=plan_problems(rows)
        if errors:raise ValueError("; ".join(errors[:3]))
    except Exception:
        r.proposed=old
        raise
    return r
