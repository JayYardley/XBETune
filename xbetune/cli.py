from __future__ import annotations
import argparse
import json
import os
import sys
import time

from . import __version__
from .kb import KnowledgeBase, default_kb_path
from .summary import verdict
from .xbe import Xbe, XbeError
from . import patch as P, textures as T, budget as B


_KB_ANNOUNCED = [False]


def _kb(args):
    path = args.kb or default_kb_path()
    kb = KnowledgeBase(path)
    if not _KB_ANNOUNCED[0]:
        _KB_ANNOUNCED[0] = True
        print(f"[KB] {path} ({'loaded' if kb.loaded_from_disk else 'new'}: {kb.stats()['fingerprints']} fingerprints, {kb.stats()['events']} events)", file=sys.stderr)
    return kb


def _scan(args, learn=True):
    from .analysis import Analyzer
    xbe = Xbe.load(args.xbe)
    kb = _kb(args) if not getattr(args, "no_kb", False) else None
    sym = False if getattr(args, "no_symbols", False) else None
    last = [""]

    def prog(stage, f):
        if sys.stderr.isatty() and stage + str(int(f * 10)) != last[0]:
            last[0] = stage + str(int(f * 10)); print(f"\r[{stage} {f * 100:3.0f}%]", end="", file=sys.stderr)

    res = Analyzer(xbe, kb=kb, include_low=getattr(args, "low", False), progress=prog,
                   learn=learn and not getattr(args, "no_learn", False), symbols=sym).run()
    if sys.stderr.isatty():
        print("\r" + " " * 20 + "\r", end="", file=sys.stderr)
    return xbe, kb, res



def cmd_catalog(a):
    """Build/search a read-only catalogue of unverified community JMP definitions."""
    from pathlib import Path
    import tempfile
    import zlib
    from .patch_catalog import SCHEMA, build_catalog, fetch_upstream_archive, match_xbe
    if a.match:
        with open(a.catalog, encoding="utf-8") as inp:
            doc = json.load(inp)
        if doc.get("schema") != SCHEMA:
            raise SystemExit("Unrecognized catalog schema")
        xbe = Xbe.load(a.match)
        matches = match_xbe(doc.get("definitions", []), xbe.identity()["title_id"],
                            zlib.crc32(bytes(xbe.data)) & 0xffffffff)
        if not matches:
            print("No patch definitions match this game's Title ID.")
            return
        for d in matches:
            print(f"[{d['identity_match']}] {d['name']} · {d['category_claimed']} · {d['author']}")
            print(f"  {d['assessment']} · RENDERING NOT VERIFIED · {d['source_url']}")
        return
    if a.sync:
        with tempfile.TemporaryDirectory() as tmp:
            location = fetch_upstream_archive(Path(tmp) / "magic.zip")
            result = build_catalog(location)
    elif a.source:
        result = build_catalog(a.source)
    else:
        raise SystemExit("Supply --source <JMP-folder-or-ZIP> or --sync")
    with open(a.out, "w", encoding="utf-8") as target:
        json.dump(result, target, indent=2, ensure_ascii=False)
    print(f"Indexed {result['count']} unverified community patch definitions; "
          f"{len(result['import_errors'])} import issues -> {a.out}")


def cmd_pair_study(a):
    from .reference_pair import study_pair
    if (a.mode_table_va is None)!=(a.mode_table_count is None):
        raise ValueError("Specify both mode table VA and record count")
    table=None if a.mode_table_va is None else (a.mode_table_va,a.mode_table_count)
    original=Xbe.load(a.xbe)
    if str(a.candidate).lower().endswith(".ips"):
        from .reference_ips import study_ips,read_patch
        report=study_ips(original,read_patch(a.candidate),mode_table=table)
    else:report=study_pair(original,Xbe.load(a.candidate),mode_table=table)
    if a.report:
        with open(a.report,"x",encoding="utf-8") as f:json.dump(report,f,indent=2)
    print(json.dumps({k:v for k,v in report.items() if k not in ("ranges","reviewed_mode_table")},indent=2))

def cmd_case_study(a):
    """Read-only JMP/XBE/INI comparison, with optional explicit KB ingestion."""
    from .reference_patch import study_paths, learn_reference
    result = study_paths(a.xbe, a.jmp, a.ini)
    src, meta = result["source"], result["reconstruction"]
    print(f"REFERENCE STUDY: {src['title']}  title ID: 0x{src['title_id']:08X}" if src["title_id"] else "REFERENCE STUDY")
    print(f"  source SHA256  {src['sha256']}")
    print(f"  derived SHA256 {meta['sha256']}  (IN MEMORY ONLY; NOT A RUNTIME TEST)")
    print(f"  file {src['bytes']:,} -> {meta['bytes']:,} bytes  (+{meta['appended_bytes']:,} append)")
    print(f"  sections {meta['source_sections']} -> {meta['new_sections']}   header image size 0x{meta['source_image_size']:X} -> 0x{meta['new_image_size']:X}")
    print(f"  {result['jmp']['offset_records']} file-offset edits, {result['jmp']['search_pairs']} search pairs, {result['jmp']['append_records']} appends")
    for sec in result["section_changes"]:
        if sec['change'] == 'added':
            x = sec['after'];print(f"  new section {x['name']} VA 0x{x['va']:X} raw 0x{x['raw']:X} size {x['rawsize']:,} flags 0x{x['flags']:X}")
    for hook in result['detours']:
        print(f"  detour 0x{hook['source_va']:08X} -> 0x{hook['target_va']:08X} ({hook['opcode']}, section={hook['target_section']}, executable={hook['executable_target']})")
    opts, table = result['ini']['options'], result['ini']['table']
    print(f"  INI options {len(opts)}; located in binary: {result['ini']['linked_embedded_keys']}; hash scheme: {table['hash_algorithm'] or 'not inferred'}")
    for opt in opts:
        record = opt['crc_table_entry']
        label = (f"hash {record['hash']}  default={record['binary_default']}" if record else
                 f"literal key at 0x{opt['embedded_key_locations'][0]['file_offset']:X}" if opt['embedded_key_locations'] else 'not linked')
        print(f"    {opt['key']:<29} INI={str(opt['value']):<8} {label}")
    if table['embedded_ini_paths']:
        print('  embedded config path(s):', ', '.join(x['path'] for x in table['embedded_ini_paths']))
    for warning in result['warnings']:
        print('  WARNING:', warning)
    if a.report:
        with open(a.report, 'w', encoding='utf-8') as f:
            json.dump(result, f, indent=2)
        print('  report ->', a.report)
    if a.graph:
        from .reference_patch import evidence_dot
        with open(a.graph, 'w', encoding='utf-8') as f:
            f.write(evidence_dot(result))
        print('  evidence graph ->', a.graph)
    if a.learn:
        kb = _kb(a)
        added = learn_reference(kb, result)
        print('  KB ->', 'structural reference recorded (NOT confirmed)' if added else 'already recorded')
        kb.close()
    else:
        print('  no KB changes; use --learn to retain structural evidence without claiming runtime success')


def cmd_reference_import(a):
    """Load a portable report into the KB without distributing the source XBE."""
    from .reference_patch import learn_reference, validate_study_report
    with open(a.report, encoding='utf-8') as f:
        report = json.load(f)
    validate_study_report(report)
    kb = _kb(a)
    added = learn_reference(kb, report)
    print('Reference study imported as UNVERIFIED STRUCTURAL EVIDENCE.' if added else 'Reference already in KB; no changes.')
    kb.close()


def cmd_reference_cases(a):
    from .reference_patch import related_cases
    kb = _kb(a)
    matches = related_cases(kb, Xbe.load(a.xbe))
    if not matches:
        print('No comparable reference patch studies have been explicitly learned.')
    for r in matches:
        print(f"[{r['match']}] {r['title']} ({r['sha256'][:12]}) shared libraries: {', '.join(r['libraries'])}")
        print('  Caution: related library or title != safe transferable patch')
    kb.close()


def print_game_notes(results):
    """Summarise launcher/menu/game XBE relationships from grounded scan evidence."""
    from . import game as GM
    games = GM.analyse_game(results)
    for g in games:
        if not (g["links"] or len(g["members"]) > 1):
            continue
        print(f"\nGAME: {g['title']}  ({g['dir']})")
        for m in g["members"]:
            by = f" started by {', '.join(m['launched_by'])}" if m["launched_by"] else ""
            print(f"  {m['name']}: {m['kind']} — {m['resolution'] or 'unknown'}, {m['level']} evidence{by}")
        for note in g["notes"]:
            print("  *", note)
        for link in g["links"]:
            for decision in link["dispatch"][:8]:
                print(f"    {link['launcher']}: {decision}")
        if not g["complete"]:
            print("  ! Game folder is incomplete; a launcher references XBEs not found in this scan.")
    return games


def cmd_game(a):
    """Interpret all XBEs in a folder as one game's launch graph."""
    from . import bulk as BK
    from . import game as GM
    folder = a.path if os.path.isdir(a.path) else os.path.dirname(os.path.abspath(a.path))
    files = BK.find_xbes([folder])
    if not files:
        sys.exit(f"no XBEs found under {folder}")
    kb = None if a.no_kb else _kb(a)
    try:
        results = BK.scan_many(files, kb, jobs=a.jobs, use_symbols=not a.no_symbols, timeout=a.timeout)
        groups = print_game_notes(results)
        if not groups:
            print("No complete XBE group could be classified.")
        for r in results:
            if r["status"] != "ok":
                print(f"{r['name']}: {r['status']} {r.get('error', r.get('reason', ''))}")
        for g in groups:
            if g["patch"]:
                print("  Possible game-side XBE targets (not automatically safe to patch): " + ", ".join(g["patch"]))
    finally:
        if kb is not None:
            kb.close()


def cmd_info(a):
    x = Xbe.load(a.xbe)
    i = x.identity()
    print(f"{i['title_name']}  (title id {i['title_id']:08X}, {i['build_type']} build)")
    print(f"sha256 {i['sha256']}\nfirst30 {i['first30']}\nbase 0x{x.base:X} entry 0x{x.entry_point:X} image 0x{x.size_of_image:X}")
    for s in x.sections:
        print(f"  {s.name:<10} va 0x{s.vaddr:08X} vsize 0x{s.vsize:07X} raw 0x{s.raw_addr:07X}+0x{s.raw_size:X} "
              f"{'X' if s.executable else '-'}{'W' if s.writable else '-'}")
    print("libs:", ", ".join(i["libs"]))
    print(f"kernel imports: {len(x.kernel_imports)}")


def cmd_scan(a):
    from . import bulk as BK
    files = BK.find_xbes(a.paths)
    if not files:
        sys.exit("no .xbe files found in: " + " ".join(a.paths))
    if len(files) == 1 and not (a.csv or a.json):
        a.xbe = files[0]
        return scan_one(a)
    kb = None if a.no_kb else _kb(a)
    t0 = time.time()
    n_ok = [0]

    def prog(done, total, rec):
        tag = {"ok": "ok", "error": "ERROR", "skipped": "skip"}[rec["status"]]
        extra = rec.get("error") or rec.get("resolution") or rec.get("reason") or ""
        print(f"[{done}/{total}] {tag:<5} {rec['name']}  {extra}", file=sys.stderr)

    results = BK.scan_many(files, kb, jobs=a.jobs, include_low=a.low, skip_known=a.skip_known,
                           use_symbols=not a.no_symbols, progress=prog, timeout=a.timeout)
    print(f"\n{'File':<34} {'Build':<7} {'D3D8':<22} {'Resolution':<11} {'Evidence':<8} {'Sites':>5} {'Syms':>5}  Title")
    for r in results:
        if r["status"] != "ok":
            print(f"{r['name'][:33]:<34} {r['status'].upper():<7} {r.get('error') or r.get('reason') or ''}")
            continue
        print(f"{r['name'][:33]:<34} {r['build']:<7} {r['d3d'][:21]:<22} {(r['resolution'] or ('(' + r['kind'] + ')' if r.get('kind') != 'game' else '-')):<11} {r['level']:<8} "
              f"{r['n_sites']:>5} {r['symbols']:>5}  {r['title'][:40]}")
    ok = [r for r in results if r["status"] == "ok"]
    print(f"\n{len(results)} file(s): {len(ok)} analysed, {sum(r['status']=='error' for r in results)} failed, "
          f"{sum(r['status']=='skipped' for r in results)} skipped | resolution patchable: {sum(r['patchable'] for r in ok)} | "
          f"weak evidence: {sum(r['level']=='weak' for r in ok)} | none found: {sum(r['level']=='none' for r in ok)} | {time.time()-t0:.0f}s")
    if kb is not None:
        print(f"knowledge base: {kb.path} (v{kb.version}, {kb.stats()['events']} events)")
    print_game_notes(results)
    if a.csv:
        BK.write_csv(results, a.csv); print("csv  ->", a.csv)
    if a.json:
        BK.write_json(results, a.json); print("json ->", a.json)


def scan_one(a):
    xbe, kb, res = _scan(a)
    if res.reanalysis:
        print(f"[KB] re-analysis: {res.reanalysis[1]}", file=sys.stderr)
    i = xbe.identity()
    print(f"{i['title_name']} - {i['build_type']} build, {', '.join(l for l in i['libs'] if l.upper().startswith(('D3D', 'XAPI')))}")
    v = verdict(res.findings)
    print()
    for line in v["lines"]:
        print("  *", line)
    print()
    shown = 0
    for f in res.findings:
        if f.confidence == "speculative" and not a.low and f.category in ("resolution_pair", "aspect_constant", "fov_constant", "screen_constant", "video_flags"):
            continue
        if f.category in ("library",) and not a.verbose:
            continue
        shown += 1
        print(f"[{f.confidence[:4]}] {f.category:<17} 0x{f.va:08X}  {f.title}")
        if a.verbose:
            for e in f.evidence:
                print(f"        - {e}")
    from . import game as GM
    hint = GM.single_hint({"name": os.path.basename(a.xbe), "findings": [asdict(f) for f in res.findings]})
    if hint:
        print("NOTE:", hint)
    hidden = len(res.findings) - shown
    print(f"\n{res.stats['insns']} instructions, {len(res.funcs)} functions, {res.stats.get('symbols', 0)} named, {len(res.findings)} findings"
          + (f" ({hidden} weak/informational hidden; --low / -v to show)" if hidden else ""))
    if a.report:
        json.dump(res.to_json(), open(a.report, "w"), indent=1, default=str)
        print("report ->", a.report)


def _wh(txt):
    return tuple(int(v) for v in txt.lower().split("x")) if txt else None


def fix_options(a):
    from .plan import PlanOptions
    res = _wh(a.resolution) or ((1280, 720) if (a.p720 or not any((a.vsync, a.buffers, a.widescreen, a.fov_scale, a.hor_plus, a.far_scale,
                                                                  a.near_scale, a.msaa, a.backbuffer, a.viewport, a.internal))) else None)
    aspect = 16 / 9 if (a.widescreen or a.hor_plus) else None
    return PlanOptions(backbuffer=_wh(a.backbuffer) or res, viewport=_wh(a.viewport) or _wh(a.backbuffer) or res,
                       internal=_wh(a.internal) or _wh(a.backbuffer) or res, vsync=a.vsync, buffers=a.buffers, msaa=a.msaa,
                       wsflag=a.widescreen, aspect_to=aspect, fov_scale=a.fov_scale, fov_horplus=(4 / 3, 16 / 9) if a.hor_plus else None,
                       far_scale=a.far_scale, near_scale=a.near_scale, scale_screen_floats=a.scale_floats,
                       include_speculative=a.include_speculative, scenario=a.scenario)


def fix_one(path, a, kb):
    from .quickfix import fix_file
    opts = fix_options(a)
    out = a.out if (a.out and len(a.paths) == 1) else None
    return fix_file(path, opts.backbuffer, a.vsync, a.buffers, a.widescreen, a.include_speculative, out, a.out_dir,
                    a.dry_run, kb, False if a.no_symbols else None, opts=opts)


def cmd_fix(a):
    from . import bulk as BK
    files = BK.find_xbes(a.paths)
    if not files:
        sys.exit("no .xbe files found")
    kb = None if a.no_kb else _kb(a)
    good = 0
    for f in files:
        try:
            info = fix_one(f, a, kb)
        except (XbeError, P.PatchError) as e:
            info = {"path": f, "ok": False, "why": str(e)}
        name = os.path.basename(f)
        if not info["ok"]:
            print(f"SKIP  {name}: {info['why']}")
            continue
        good += 1
        print(f"{'WOULD PATCH' if info['dry'] else 'PATCHED'}  {name} -> {info['out']}")
        for r in info["recipes"]:
            print(f"    [{r.confidence[:4]}] {r.description}")
        if "ram" in info:
            t = info["ram"]["target"]
            print(f"    RAM (rough): video {t['video_total_MB']:.1f} MB (+{info['ram']['delta_MB']:.1f} vs 640x480), ~{t['approx_free_MB']:.0f} MB left of 64")
    print(f"\n{good}/{len(files)} file(s) {'would be ' if a.dry_run else ''}patched. 'Patched' is not 'working': test in xemu, then "
          f"`xbetune outcome <patched.xbe> all works|broken` so the KB learns. Undo any time: `xbetune rollback <patched.xbe>`.")


def cmd_recipes(a):
    xbe, kb, res = _scan(a, learn=False)
    w, h = (int(v) for v in a.resolution.split("x")) if a.resolution else (None, None)
    recs = P.recipes_from_findings(res, resolution=(w, h) if w else None, vsync=a.vsync, buffers=a.buffers,
                                   widescreen_aspect=a.aspect, widescreen_flag=a.wsflag)
    P.save_recipes(a.out, recs)
    for r in recs:
        print(f"{r.id:<24} 0x{r.va:08X} [{r.confidence[:4]}] {r.description}")
    if a.resolution and a.buffers is None:
        print(f"\nRAM check: {json.dumps(B.compare(w, h, image_size=xbe.size_of_image), default=lambda o: round(o, 2))}")
    print(f"{len(recs)} recipes -> {a.out}  (review, then: xbetune patch {a.xbe} {a.out} -o patched.xbe)")


def cmd_patch(a):
    xbe, kb, res = _scan(a, learn=False)
    recs = P.load_recipes(a.recipes)
    if a.only:
        recs = [r for r in recs if r.id in set(a.only)]
    s = P.PatchSession(xbe, res)
    if a.dry_run:
        for r in recs:
            print(r.id, s.state(r), s.validate(r))
        print("plan problems:", s.plan(recs) or "none")
        return
    done = s.apply(recs)
    jp = s.save(a.out)
    for k, v in done.items():
        print(f"{v:>16}  {k}")
    print(f"wrote {a.out} and journal {jp}\nNOTE: 'applied' != 'works'. Test it, then: xbetune outcome {a.out} <patch-id> works|broken")
    if kb:
        for r in recs:
            kb.record_patch_attempt(xbe.sha256() if False else s.journal()["source_sha256"], r.id, r.category, "applied", fp=r.fp, detail=r.description)
        kb.save()


def cmd_storage_expand(a):
    from .storage_expansion import plan,export
    x=Xbe.load(a.xbe)
    if a.out:
        _,_,evidence,_=export(x,a.out,a.bytes)
    else:
        _,_,evidence,_=plan(x,a.bytes)
    print(json.dumps(evidence,indent=2))
    print("Storage-only control; no graphics changes. Test against the original before using expanded storage.")

def cmd_rollback(a):
    out = P.rollback_from_journal(a.patched, a.journal, a.out)
    print("restored original ->", out)


def cmd_outcome(a):
    kb = _kb(a)
    j = json.load(open(a.patched + ".xbetune-patch.json"))
    sha = j["source_sha256"]
    ids = [x["id"] for x in j["applied"]] if a.patch_id == "all" else [a.patch_id]
    for i in ids:
        kb.record_outcome(sha, i, a.result, via=a.via)
    kb.save()
    print(f"recorded '{a.result}' for {len(ids)} patch(es); KB now v{kb.version}")


def cmd_label(a):
    from .analysis import Analyzer
    xbe = Xbe.load(a.xbe)
    kb = _kb(a)
    res = Analyzer(xbe, learn=False).run()
    va = int(a.va, 0)
    fi = res.funcs.get(va) or res.func_at(va)
    if not fi or not fi.fp:
        sys.exit("no fingerprintable function at that address (too short or not code)")
    kb.register_xbe(xbe.identity())
    kb.label_function(xbe.sha256(), fi.va, fi.fp, a.name, a.classification, source="user", notes=a.notes or "")
    kb.save()
    print(f"labelled 0x{fi.va:X} as {a.name} [{a.classification}] fp={fi.fp.exact}")


def cmd_tex(a):
    """List/extract textures from XBEs, XPR/XBX files and folders of them (XPR0 containers inside XBEs included)."""
    from PIL import Image
    import numpy as np
    files = []
    for p in a.paths:
        if os.path.isdir(p):
            for root, _, fs in os.walk(p):
                files += [os.path.join(root, f) for f in sorted(fs) if f.lower().endswith((".xbe", ".xpr", ".xbx"))]
        else:
            files.append(p)
    if a.extract:
        os.makedirs(a.extract, exist_ok=True)
    total = 0
    for f in files:
        try:
            blob = open(f, "rb").read()
            texs = T.scan_file(f)
        except Exception as e:
            print(f"{os.path.basename(f)}: {e}"); continue
        if not texs:
            continue
        print(f"{os.path.basename(f)}: {len(texs)} texture(s)")
        for i, t in enumerate(texs):
            total += 1
            print(f"  {i:3d} {t.container:<10} {t.label()} [{t.source}, {t.confidence}]")
            if a.extract:
                try:
                    img = T.decode(blob[t.data_off:t.data_off + t.data_size + 16], t)
                    Image.fromarray(img).save(os.path.join(a.extract, f"{os.path.splitext(os.path.basename(f))[0]}_{i:03d}_{t.fmt_name}_{t.width}x{t.height}.png"))
                except Exception as e:
                    print(f"      (decode failed: {e})")
    print(f"{total} texture(s) in {len(files)} file(s)")
    if a.replace is not None:
        xbe = Xbe.load(files[0]); texs = T.scan_xbe(xbe); t = texs[a.replace[0]]
        rgba = np.asarray(Image.open(a.replace[1]).convert("RGBA"))
        new = T.encode_texture(rgba, t)
        r = P.Recipe(f"tex{a.replace[0]}", f"replace texture {t.label()}", xbe.off_to_va(t.data_off), bytes(xbe.data[t.data_off:t.data_off + t.data_size]), new, category="texture")
        s = P.PatchSession(xbe); s.apply([r]); print("wrote", a.out, s.save(a.out))


def cmd_budget(a):
    print(json.dumps(B.compare(a.width, a.height, back_buffers=a.buffers, msaa=a.msaa, depth_bpp=a.depth), indent=1, default=lambda o: round(o, 2)))


def cmd_kb(a):
    kb = _kb(a)
    print(f"file: {kb.path}  ({'exists' if os.path.exists(kb.path) else 'not written yet'})")
    print(json.dumps(kb.stats(), indent=1))
    print(f"store: {kb.store_path}")
    if a.verify:
        check = kb.integrity()
        print("integrity:", json.dumps(check, indent=1))
        if not check["ok"]:
            raise SystemExit(2)
    if a.backup:
        print("backup ->", kb.backup(a.backup))
    if a.history:
        for e in kb.history(a.history):
            print(e["id"], e["ts"], e["type"], {k: v for k, v in e.items() if k not in ("id", "ts", "type", "sha")})


def cmd_ghidra(a):
    from . import bridge_ghidra as G
    if a.export:
        print(G.export_with_pyghidra(a.xbe, a.ghidra_dir, a.json), "functions exported")
    else:
        print(G.import_ghidra_json(_kb(a), Xbe.load(a.xbe), a.json), "labels imported")


def cmd_xemu(a):
    from . import bridge_xemu as X
    if a.diff:
        print(json.dumps(X.diff_images(a.diff[0], a.diff[1], a.diff_out), indent=1)); return
    try:
        iso = a.iso or X.build_iso(a.game_dir, a.xbe, a.xiso_cmd, os.path.join(os.path.dirname(a.out) or ".", "test.iso"))
        print(X.run_and_capture(a.xemu, iso, a.seconds, a.out))
    except (X.DiscBuildError, ValueError) as exc:
        raise SystemExit(f"XISO/xemu setup failed: {exc}") from exc



def cmd_runtime_preflight(a):
    from .runtime_io import inspect
    print(json.dumps(inspect(Xbe.load(a.xbe),a.path,a.ini),indent=2))


def cmd_import_review(a):
    from .import_relocation import inventory
    report=inventory(Xbe.load(a.xbe))
    print(json.dumps(report,indent=2))

def cmd_runtime_probe(a):
    from .runtime_inject import build,export
    from .analysis import Analyzer
    x=Xbe.load(a.xbe)
    analysis=Analyzer(x,None,False).run()
    approval=None
    if a.import_review:
        with open(a.import_review,encoding="utf-8") as f:approval=json.load(f)
    result,manifest=build(x,analysis,path=a.path,ini_name=a.ini,call_va=a.call,cave_va=a.cave,reviewed=a.reviewed,extend_kernel=a.extend_kernel,data_header=a.data_header,timing_va=a.timing_va,timing_read_va=a.timing_read_va,timing_reviewed=a.timing_reviewed,relocate_headers=a.relocate_headers,import_review=approval,memory_telemetry=a.memory_telemetry,standard_debug=a.standard_debug)
    export(a.out,result,manifest,a.enabled)
    print(json.dumps(manifest,indent=2))


def cmd_xemu_preflight(a):
    from .xemu_host import inspect
    print(json.dumps(inspect(xemu=a.xemu,xdvdfs=a.xdvdfs,mcpx=a.mcpx,bios=a.bios,hdd=a.hdd),indent=2))


def cmd_xemu_isolated(a):
    from .xemu_runner import run
    result=run(xemu=a.xemu,mcpx=a.mcpx,bios=a.bios,hdd=a.hdd,iso=a.iso,seconds=a.seconds,display=a.display,eeprom=a.eeprom,ram_mb=a.ram,screenshot=a.screenshot)
    if a.out:
        with open(a.out,"x",encoding="utf-8") as stream:json.dump(result,stream,indent=2)
    print(json.dumps(result,indent=2))


def cmd_xemu_compare(a):
    from .xemu_compare import run
    result=run(baseline=a.baseline,candidate=a.candidate,xdvdfs=a.xdvdfs,xemu=a.xemu,mcpx=a.mcpx,bios=a.bios,hdd=a.hdd,seconds=a.seconds,display=a.display,ram_mb=a.ram,eeprom=a.eeprom,screenshots=a.screenshots)
    if a.out:
        with open(a.out,"x",encoding="utf-8") as stream:json.dump(result,stream,indent=2)
    print(json.dumps(result,indent=2))


def cmd_game_coverage(a):
    """Read-only game-wide XBE inventory or an opt-in complete test sweep."""
    from .game_coverage import GameSourceError, inventory_game, save_coverage
    from .game_suite import run_game_suite
    from .xemu_telemetry import XemuTraceError
    try:
        if a.run_all:
            if not a.xemu or not a.xdvdfs:
                raise GameSourceError('Full xemu tests require --xemu and --xdvdfs')
            result=run_game_suite(a.source, xemu=a.xemu, xdvdfs=a.xdvdfs,
                                  cci_converter=a.cci_converter, seconds=a.seconds,
                                  headless=not a.windowed, output_report=a.out)
        else:
            coverage=inventory_game(a.source,xdvdfs=a.xdvdfs,
                                    cci_converter=a.cci_converter)
            result=coverage.to_json()
            if a.out:
                save_coverage(coverage,a.out)
        print(json.dumps(result,indent=2))
    except (GameSourceError, XemuTraceError, OSError) as exc:
        raise SystemExit(f'Game coverage failed: {exc}') from exc


def cmd_gui(a):
    from .gui import main
    main(a.kb or default_kb_path(), a.xbe)


def cmd_jmp_export(a):
    from .jmp_export import export
    from .xbe import Xbe
    print(json.dumps(export(Xbe.load(a.xbe),Xbe.load(a.patched),a.out,mode=a.mode,padding=a.padding,author=a.author),indent=2))

def cmd_offline_retest_import(a):
    from .auto_pipeline import load
    from .offline_retest import import_retest
    result=import_retest(a.session,load(a.session),a.diagnostic,a.manifest,a.log,outcome=a.outcome)
    print(json.dumps(result,indent=2))

def build_parser():
    p = argparse.ArgumentParser(prog="xbetune", description=f"xbetune {__version__} - Xbox XBE video analysis & patching workbench")
    p.add_argument("--kb", default=None, help="knowledge base file (default: $XBETUNE_KB, ./xbetune-kb.json, else ~/.xbetune/xbetune-kb.json)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, xbe=True, **kw):
        sp = sub.add_parser(name, **kw)
        if xbe:
            sp.add_argument("xbe")
        sp.set_defaults(fn=fn)
        return sp

    s = sub.add_parser("catalog", help="build/search a read-only Magic Patches definition index")
    s.add_argument("--source", help="local JMP directory or GitHub ZIP")
    s.add_argument("--sync", action="store_true", help="download public Magic Patches repo on demand")
    s.add_argument("--out", default="patch-definitions.json", help="output catalog JSON")
    s.add_argument("--catalog", default="patch-definitions.json", help="definitions JSON for --match")
    s.add_argument("--match", metavar="GAME.XBE", help="list matching patches without applying them")
    s.set_defaults(fn=cmd_catalog)
    add("info", cmd_info)
    s = add("offline-retest-import",cmd_offline_retest_import,xbe=False,help="associate reviewed offline diagnostics with latest failed local test")
    for name in ("session","diagnostic","manifest","log"):s.add_argument("--"+name,required=True)
    s.add_argument("--outcome",required=True,choices=("black_screen","freeze","crash"))
    s = add("jmp-export",cmd_jmp_export,help="export verified binary-only JMP including APPEND")
    s.add_argument("patched");s.add_argument("--out",required=True)
    s.add_argument("--mode",choices=("offset","search"),default="offset")
    s.add_argument("--padding",type=int,default=10);s.add_argument("--author",default="XBETune")
    s = add("pair-study",cmd_pair_study,help="read-only same-layout stock/candidate XBE or IPS comparison")
    s.add_argument("candidate");s.add_argument("--report");s.add_argument("--mode-table-va",type=lambda v:int(v,0));s.add_argument("--mode-table-count",type=int)
    s = add("case-study", cmd_case_study, help="analyse a JMP against a clean XBE and optional INI (read-only)")
    s.add_argument("jmp"); s.add_argument("--ini", help="external patch configuration file")
    s.add_argument("--report", help="write a JSON forensics report (NO patched XBE)")
    s.add_argument("--graph", help="export evidence-dependency graph as Graphviz .dot")
    s.add_argument("--learn", action="store_true", help="append static reference to KB, not a working-game confirmation")
    s = sub.add_parser("reference-import", help="import a portable XBETune case-study JSON into the KB (static evidence only)")
    s.add_argument("report"); s.set_defaults(fn=cmd_reference_import)
    s = add("reference-cases", cmd_reference_cases, help="find learned patch precedents by title ID and library versions")
    s = sub.add_parser("scan", help="analyse one XBE (detailed) or many/folders (table + CSV/JSON)")
    s.add_argument("paths", nargs="+", help="XBE files and/or folders (searched recursively)")
    s.add_argument("--low", action="store_true", help="include speculative findings / low-confidence KB data")
    s.add_argument("-v", "--verbose", action="store_true"); s.add_argument("--report", help="full JSON report (single file)")
    s.add_argument("-j", "--jobs", type=int, default=0, help="parallel workers for bulk scans (default: CPUs-1)")
    s.add_argument("--csv"); s.add_argument("--json"); s.add_argument("--skip-known", action="store_true", help="skip XBEs already analysed when the KB hasn't meaningfully grown")
    s.add_argument("--no-symbols", action="store_true", help="don't run the XbSymbolDatabase helper")
    s.add_argument("--timeout", type=float, default=900.0, help="seconds before a stuck file is killed and reported")
    s.add_argument("--no-learn", action="store_true"); s.add_argument("--no-kb", action="store_true")
    s.set_defaults(fn=cmd_scan)
    s = add("runtime-preflight",cmd_runtime_preflight,help="inspect existing kernel imports and runtime configuration identity")
    s.add_argument("--path",required=True);s.add_argument("--ini",default="xbetune.ini")
    s = add("import-review",cmd_import_review,help="inventory literal kernel thunk references for explicit review")
    s = add("runtime-probe",cmd_runtime_probe,help="research-only reviewed diagnostic INI injection (Linux compiler required)")
    s.add_argument("--path",required=True);s.add_argument("--ini",default="xbetune.ini")
    s.add_argument("--call",type=lambda v:int(v,0),required=True);s.add_argument("--cave",type=lambda v:int(v,0),help="reviewed executable padding")
    s.add_argument("--reviewed",action="store_true");s.add_argument("--enabled",type=int,choices=(0,1),default=1)
    s.add_argument("--extend-kernel",action="store_true",help="reviewed in-place kernel thunk extension")
    s.add_argument("--data-header",type=lambda v:int(v,0),help="reviewed unused header metadata address for a new data section")
    s.add_argument("--timing-va",type=lambda v:int(v,0),help="reviewed writable stock Hz divisor")
    s.add_argument("--timing-read-va",type=lambda v:int(v,0),help="decoded absolute DWORD DIV using divisor")
    s.add_argument("--timing-reviewed",action="store_true",help="confirm cycle-to-time semantics, all consumers and safe initialization ordering")
    s.add_argument("--relocate-headers",action="store_true",help="reviewed table copy into zero header slack and independent code/data sections")
    s.add_argument("--import-review",help="explicit SHA-bound JSON review of every original import operand; requires relocated headers")
    s.add_argument("--memory-telemetry",action="store_true",help="read-only MmQueryStatistics diagnostic, separate from timing correction")
    s.add_argument("--standard-debug",action="store_true",help="reviewed passive standard diagnostics: INI fingerprint, parsed profile and initialization RAM")
    s.add_argument("--out",required=True)
    s = sub.add_parser('xemu-preflight', help='inspect host headless test readiness without launching or installing anything')
    for name in ('xemu','xdvdfs','mcpx','bios','hdd'):s.add_argument('--'+name)
    s.set_defaults(fn=cmd_xemu_preflight)
    s = sub.add_parser('xemu-isolated', help='run private game media in an isolated Linux emulator configuration')
    for name in ('xemu','mcpx','bios','hdd','iso'):s.add_argument('--'+name,required=True)
    s.add_argument('--eeprom');s.add_argument('--seconds',type=int,default=30)
    s.add_argument('--display',choices=('xvfb','none'),default='xvfb');s.add_argument('--out')
    s.add_argument('--ram',type=int,choices=(64,128),default=64)
    s.add_argument('--screenshot',help='optional private PNG of final virtual display')
    s.set_defaults(fn=cmd_xemu_isolated)
    s = sub.add_parser('xemu-compare',help='observe complete original and patched disc images with isolated equivalent emulator settings')
    for name in ('baseline','candidate','xdvdfs','xemu','mcpx','bios','hdd'):s.add_argument('--'+name,required=True)
    s.add_argument('--eeprom');s.add_argument('--seconds',type=int,default=45)
    s.add_argument('--display',choices=('xvfb','none'),default='xvfb')
    s.add_argument('--ram',type=int,choices=(64,128),default=64)
    s.add_argument('--screenshots',help='existing private directory for baseline/candidate PNGs')
    s.add_argument('--out');s.set_defaults(fn=cmd_xemu_compare)
    s = sub.add_parser('game-coverage', help='inventory every XBE in a folder/ISO/CCI; optionally smoke-test all through xemu')
    s.add_argument('source', help='game folder, ISO/XISO or CCI image')
    s.add_argument('--xdvdfs', help='path to xdvdfs packer/extractor (required for disc images/tests)')
    s.add_argument('--cci-converter', help='path to xverter CLI for CCI images')
    s.add_argument('--out', help='save JSON report without overwriting an existing file')
    s.add_argument('--run-all', action='store_true', help='attempt every parseable XBE in separate temporary discs')
    s.add_argument('--xemu', help='path to installed xemu (for --run-all)')
    s.add_argument('--seconds', type=int, default=25, help='run duration per XBE, 1..300 seconds')
    s.add_argument('--windowed', action='store_true', help='run graphical xemu instead of experimental -display none')
    s.set_defaults(fn=cmd_game_coverage)
    s = sub.add_parser("game", help="analyse all XBEs in one game folder, including launcher and menu relationships")
    s.add_argument("path", help="folder or XBE whose folder to inspect")
    s.add_argument("--no-kb", action="store_true"); s.add_argument("--no-symbols", action="store_true")
    s.add_argument("--timeout", type=float, default=900.0)
    s.add_argument("-j", "--jobs", type=int, default=0)
    s.set_defaults(fn=cmd_game)
    s = sub.add_parser("fix", help="one step: analyse + patch (default 720p). Accepts files/folders.")
    s.add_argument("paths", nargs="+"); s.add_argument("--720p", dest="p720", action="store_true", help="1280x720 (default if nothing else asked)")
    s.add_argument("--resolution", help="e.g. 848x480, 1920x1080"); s.add_argument("--vsync", choices=["on", "off"])
    s.add_argument("--buffers", type=int); s.add_argument("--widescreen", action="store_true", help="4:3->16:9 constants + WIDESCREEN flag (speculative)")
    s.add_argument("--backbuffer", help="WxH present-parameters size (default: --resolution)"); s.add_argument("--viewport", help="WxH viewport size (default: back buffer)")
    s.add_argument("--internal", help="WxH render targets / screen-space constants (default: back buffer)")
    s.add_argument("--fov-scale", type=float, help="multiply FOV constants/args"); s.add_argument("--hor-plus", action="store_true", help="widen horizontal FOV for 4:3 -> 16:9 keeping vertical FOV")
    s.add_argument("--far-scale", type=float, help="multiply far plane / draw distance"); s.add_argument("--near-scale", type=float)
    s.add_argument("--scenario", default="auto", choices=["auto", "any", "sd4x3", "sd_wide", "480p", "720p", "1080i", "pal"],
                   help="video setup you run with: patch only the branch/table slot that serves it (games pick sizes per video mode)")
    s.add_argument("--msaa", choices=["none", "2x", "4x", "9x"]); s.add_argument("--scale-floats", action="store_true", help="scale screen-space float constants (speculative)")
    s.add_argument("-o", "--out"); s.add_argument("--out-dir"); s.add_argument("--dry-run", action="store_true")
    s.add_argument("--include-speculative", action="store_true"); s.add_argument("--no-symbols", action="store_true"); s.add_argument("--no-kb", action="store_true")
    s.set_defaults(fn=cmd_fix)
    s = add("recipes", cmd_recipes); s.add_argument("-o", "--out", default="recipes.json")
    s.add_argument("--resolution", help="e.g. 1280x720"); s.add_argument("--vsync", choices=["on", "off"]); s.add_argument("--buffers", type=int)
    s.add_argument("--aspect", action="store_true", help="4:3 -> 16:9 float constants"); s.add_argument("--wsflag", action="store_true")
    s.add_argument("--no-kb", action="store_true"); s.add_argument("--low", action="store_true"); s.add_argument("--no-symbols", action="store_true")
    s = add("patch", cmd_patch); s.add_argument("recipes"); s.add_argument("-o", "--out", default="patched.xbe")
    s.add_argument("--only", nargs="*"); s.add_argument("--dry-run", action="store_true"); s.add_argument("--no-kb", action="store_true"); s.add_argument("--no-symbols", action="store_true")
    s = add("storage-expand",cmd_storage_expand,help="review final-section storage expansion; optional isolated control export")
    s.add_argument("--bytes",type=int,default=4096);s.add_argument("-o","--out",help="new XBE path (omit to inspect only)")
    s = add("rollback", cmd_rollback, xbe=False); s.add_argument("patched"); s.add_argument("--journal"); s.add_argument("--out")
    s = add("outcome", cmd_outcome, xbe=False); s.add_argument("patched"); s.add_argument("patch_id"); s.add_argument("result", choices=["works", "broken", "untested"])
    s.add_argument("--via", default="manual")
    s = add("label", cmd_label); s.add_argument("va"); s.add_argument("name"); s.add_argument("--class", dest="classification", default="user_named"); s.add_argument("--notes")
    s = sub.add_parser("tex", help="list/extract textures from XBE/XPR files or folders"); s.add_argument("paths", nargs="+"); s.set_defaults(fn=cmd_tex); s.add_argument("--extract"); s.add_argument("--replace", nargs=2, metavar=("INDEX", "PNG"), type=lambda v: v)
    s.add_argument("-o", "--out", default="patched.xbe")
    s = add("budget", cmd_budget, xbe=False); s.add_argument("width", type=int); s.add_argument("height", type=int)
    s.add_argument("--buffers", type=int, default=1); s.add_argument("--msaa", type=int, default=1); s.add_argument("--depth", type=int, default=4)
    s = add("kb", cmd_kb, xbe=False); s.add_argument("--history", metavar="SHA256")
    s.add_argument("--verify", action="store_true", help="run SQLite integrity and manifest/version checks")
    s.add_argument("--backup", metavar="PATH.json", help="write a consistent, portable KB snapshot (manifest + SQLite)")
    s = add("ghidra", cmd_ghidra); s.add_argument("json"); s.add_argument("--export", action="store_true"); s.add_argument("--ghidra-dir")
    s = add("xemu", cmd_xemu, xbe=False); s.add_argument("--xemu"); s.add_argument("--iso"); s.add_argument("--game-dir"); s.add_argument("--xbe")
    s.add_argument("--xiso-cmd", default="xdvdfs pack {dir} {iso}",
                   help="restricted safe packer command template (xdvdfs pack or extract-xiso -c)"); s.add_argument("--seconds", type=float, default=45)
    s.add_argument("--out", default="shot.png"); s.add_argument("--diff", nargs=2); s.add_argument("--diff-out")
    s = add("gui", cmd_gui, xbe=False); s.add_argument("xbe", nargs="?")
    return p


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        argv = ["gui"]
    a = build_parser().parse_args(argv)
    if getattr(a, "replace", None):
        a.replace = (int(a.replace[0]), a.replace[1])
    try:
        a.fn(a)
    except (XbeError, P.PatchError) as e:
        sys.exit(f"error: {e}")


if __name__ == "__main__":
    main()
