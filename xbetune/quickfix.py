"""One-step 'analyse + choose safe patches + write file' used by both `xbetune fix` and the GUI."""
from __future__ import annotations
import os
from typing import Optional

from .analysis import Analyzer
from .summary import verdict
from .xbe import Xbe
from . import patch as P, budget as B


def select_recipes(res, resolution=None, vsync=None, buffers=None, widescreen=False, include_speculative=False, opts=None):
    from .plan import PlanOptions, build_plan, plan_recipes
    if opts is None:
        opts = PlanOptions(backbuffer=resolution, vsync=vsync, buffers=buffers, wsflag=widescreen,
                           aspect_to=16 / 9 if widescreen else None, include_speculative=include_speculative)
    return plan_recipes(build_plan(res, opts))


def fix_file(path: str, resolution: Optional[tuple] = (1280, 720), vsync=None, buffers=None, widescreen=False,
             include_speculative=False, out=None, out_dir=None, dry_run=False, kb=None, symbols=None, xbe=None, res=None,
             opts=None, recipes=None) -> dict:
    xbe = xbe or Xbe.load(path)
    res = res or Analyzer(xbe, kb=kb, symbols=symbols).run()
    recs = recipes if recipes is not None else select_recipes(res, resolution, vsync, buffers, widescreen, include_speculative, opts)
    if opts is not None and opts.backbuffer:
        resolution = opts.backbuffer
    v = verdict(res.findings)
    if not recs:
        return {"path": path, "ok": False, "why": "nothing patchable with enough evidence. " + v["lines"][0]
                + " Try `xbetune scan -v --low` or --include-speculative."}
    tag = f"{resolution[0]}x{resolution[1]}" if resolution else "patched"
    stem = os.path.splitext(os.path.basename(path))[0]
    out = out or os.path.join(out_dir or os.path.dirname(path) or ".", f"{stem}.{tag}.xbe")
    s = P.PatchSession(Xbe(bytes(xbe.data), path), res)      # never mutate the caller's loaded XBE
    problems = s.plan(recs)
    if problems:
        return {"path": path, "ok": False, "why": "; ".join(problems)}
    info = {"path": path, "ok": True, "out": out, "recipes": recs, "verdict": v, "dry": dry_run}
    if not dry_run:
        s.apply(recs)
        os.makedirs(os.path.dirname(out) or ".", exist_ok=True)
        info["journal"] = s.save(out)
        if kb:
            src = s.journal()["source_sha256"]
            for r in recs:
                kb.record_patch_attempt(src, r.id, r.category, "applied", fp=r.fp, detail=r.description)
            kb.save()
    if resolution:
        info["ram"] = B.compare(*resolution, back_buffers=2, image_size=xbe.size_of_image)
    return info
