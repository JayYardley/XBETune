"""Complete per-executable, transactionally reversible loader-entry research."""
import hashlib
import json
import struct

import pytest

from tests.test_xploder_adapter import fake, real_fixture
from xbetune import companion_entry_qualification as Q
from xbetune import companion_boot_identity as I
from xbetune import xploder_adapter as X
from xbetune import auto_pipeline as A
from xbetune.xbe import Xbe
from xbetune.overlay_companion import CompanionError

RAW = real_fixture()


def setup(tmp_path, monkeypatch, names=("default.xbe",), raw=RAW):
    folder=tmp_path/"suite";folder.mkdir()
    game=tmp_path/"separate-original-game";game.mkdir()
    for rel in names:
        p=game/rel
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(raw)
    title=Xbe(raw).cert.title_id
    assert title
    targets=tuple(I.PreparedTarget(
        relative=rel,title_id=title,
        executable_sha256=hashlib.sha256(raw).hexdigest(),
        ini_sha256=None,role=("unchanged" if i==0 else "patched"))
        for i,rel in enumerate(names))
    current={
        "key":("multi:" if len(names)>1 else "plan:")+"f"*64,
        "sha256":"f"*64,
    }
    session={"id":"e"*32,"phase":"test","current":current}
    monkeypatch.setattr(Q,"current_prepared_targets",lambda *a:targets)
    monkeypatch.setattr(A,"current_manifest",lambda *a:(game/names[0],{}))
    helper=tmp_path/"reviewed-XboxImageXploder.exe";helper.write_bytes(b"mock tool")
    return folder,game,session,targets,helper


def build(folder,s,helper):
    return Q.prepare(folder,s,helper=helper,runner=fake)


def test_exact_8k_allocator_and_legacy_capacity_retained():
    p=X.shared_plan(Q.COMPONENTS,capacity=8192)
    assert p["capacity_bytes"]==8192
    assert (p["code_bytes"],p["data_bytes"])==(4096,4096)
    assert [v["offset"] for v in p["components"]]==[0,0]
    assert X.shared_plan(
        [("code","code",16),("data","data",16)])["capacity_bytes"]==32768
    assert X.shared_plan(
        [("code","code",16),("data","data",16)],capacity=65536)["capacity_bytes"]==65536
    for capacity in (4096,12288,16384,0,8193):
        with pytest.raises(Exception):
            X.shared_plan(Q.COMPONENTS,capacity=capacity)


def test_single_boot_entry_candidate_and_byte_perfect_recursive_rollback(tmp_path,monkeypatch):
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch)
    original=(game/"default.xbe").read_bytes()
    result=build(folder,s,helper)
    assert result["generated"]==1 and result["blocked"]==0
    assert not result["reused_existing"]
    out=Q.Path(result["folder"])
    candidate=(out/"candidates"/"default.xbe").read_bytes()
    journal=json.loads((out/"proof"/"000.json").read_text())
    report=json.loads((out/"entry-qualification.json").read_text())
    expected=(out/"boot-expectations"/"000.bin").read_bytes()
    image=Xbe(candidate)
    assert image.entry_point==journal["entry_va"]
    assert image.build_type==Xbe(original).build_type
    assert journal["workspace_mode"]=="compact_new"
    assert len(candidate)==len(original)+8192
    assert image.sections[-2].flags==6 and image.sections[-1].flags==3
    assert Q.restore_entry(candidate,journal)==original
    assert (game/"default.xbe").read_bytes()==original
    assert report["members"][0]["additional_file_backed_pages"]==2
    assert report["members"][0]["network_enabled"] is False
    assert report["all_members_attached"] is False
    assert report["physical_hardware_qualified"] is False
    assert report["automatic_deploy_allowed"] is False
    assert len(expected)==100
    assert struct.unpack_from("<I",expected)[0]==targets[0].title_id
    assert expected[4:36]==hashlib.sha256(candidate).digest()
    assert expected[36:68]==I.path_digest("default.xbe")
    assert expected[68:100]==bytes(32)
    assert "game" not in [part.name for part in out.parents]


def test_case_distinct_multi_member_candidates_keep_exact_relative_path(tmp_path,monkeypatch):
    paths=("default.xbe","sibling.xbe","levels/default.xbe")
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch,paths)
    result=build(folder,s,helper)
    assert result["generated"]==3 and result["blocked"]==0
    root=Q.Path(result["folder"])
    hashes=[]
    for i,target in enumerate(targets):
        j=json.loads((root/"proof"/f"{i:03d}.json").read_text())
        raw=(root/"candidates"/target.relative).read_bytes()
        assert Q.restore_entry(raw,j)==(game/target.relative).read_bytes()
        expect=(root/"boot-expectations"/f"{i:03d}.bin").read_bytes()
        assert expect[36:68]==I.path_digest(target.relative)
        assert expect[4:36]==hashlib.sha256(raw).digest()
        assert len(raw)==len(RAW)+8192
        hashes.append(expect[36:68])
    assert len(set(hashes))==3
    assert not any((root/"candidates"/p).is_symlink() for p in paths)


def test_duplicate_preparation_is_read_only_and_tamper_is_rejected(tmp_path,monkeypatch):
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch)
    first=build(folder,s,helper)
    second=build(folder,s,helper)
    assert first["folder"]==second["folder"]
    assert second["reused_existing"] and second["generated"]==1
    candidate=Q.Path(first["folder"])/"candidates"/"default.xbe"
    bytes_=bytearray(candidate.read_bytes());bytes_[-1]^=1
    candidate.write_bytes(bytes_)
    with pytest.raises(CompanionError,match="invalid|changed"):
        build(folder,s,helper)
    assert len(list(folder.glob("companion-entry-*")))==1
    assert (game/"default.xbe").read_bytes()==RAW


def test_modified_journal_or_native_expectation_fails_duplicate_verification(tmp_path,monkeypatch):
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch)
    first=build(folder,s,helper)
    p=Q.Path(first["folder"])/"boot-expectations"/"000.bin"
    v=bytearray(p.read_bytes());v[-1]=1;p.write_bytes(v)
    with pytest.raises(CompanionError,match="expectation"):
        build(folder,s,helper)
    p.write_bytes(bytes(v[:-1])+b"\0")
    q=Q.Path(first["folder"])/"proof"/"000.json"
    data=json.loads(q.read_text());data["original_entry_header"]="00000000"
    q.write_text(json.dumps(data))
    with pytest.raises(CompanionError,match="rollback"):
        build(folder,s,helper)


def test_unsupported_member_is_preserved_and_siblings_continue(tmp_path,monkeypatch):
    paths=("default.xbe","nested/bad.xbe","sibling.xbe")
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch,paths)
    bad=game/"nested"/"bad.xbe";bad.write_bytes(b"not an Xbox executable")
    mutated=list(targets)
    mutated[1]=I.PreparedTarget("nested/bad.xbe",targets[1].title_id,
                                hashlib.sha256(bad.read_bytes()).hexdigest())
    monkeypatch.setattr(Q,"current_prepared_targets",lambda *a:tuple(mutated))
    result=build(folder,s,helper)
    assert result["generated"]==2 and result["blocked"]==1
    out=Q.Path(result["folder"])
    assert [r["status"] for r in result["members"]]==[
        "generated_entry_only","blocked","generated_entry_only"]
    assert not (out/"candidates"/"nested"/"bad.xbe").exists()
    assert (game/"nested"/"bad.xbe").read_bytes()==b"not an Xbox executable"
    assert (out/"candidates"/"sibling.xbe").is_file()


def test_missing_external_tool_fails_individual_members_without_source_edits(tmp_path,monkeypatch):
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch,("default.xbe","nested/game.xbe"))
    result=build(folder,s,tmp_path/"missing.exe")
    assert result["generated"]==0 and result["blocked"]==2
    assert all(x["status"]=="blocked" for x in result["members"])
    assert (game/"default.xbe").read_bytes()==RAW


def test_cancel_mid_chain_cleans_every_partial_file(tmp_path,monkeypatch):
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch,
                                         ("default.xbe","nested/game.xbe"))
    count=[0]
    def progress(_):
        count[0]+=1
    with pytest.raises(CompanionError,match="cancelled"):
        Q.prepare(folder,s,helper=helper,runner=fake,progress=progress,
                  stopped=lambda:count[0]>=1)
    assert not list(folder.iterdir())
    assert (game/"default.xbe").read_bytes()==RAW


def test_existing_empty_allocator_workspace_is_reused_only_with_valid_journal(
        tmp_path,monkeypatch):
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch)
    source=game/"default.xbe"
    initial=source.read_bytes()
    workspace,_,allocator=X.shared_workspace(
        source,Q.COMPONENTS,helper=helper,runner=fake,capacity=8192)
    source.write_bytes(workspace)
    Q.Path(str(source)+".xbetune-patch.json").write_text(json.dumps(allocator))
    scope=I.PreparedTarget("default.xbe",targets[0].title_id,
                           hashlib.sha256(workspace).hexdigest())
    monkeypatch.setattr(Q,"current_prepared_targets",lambda *a:(scope,))
    done=build(folder,s,helper)
    assert done["generated"]==1
    assert done["members"][0]["workspace_mode"]=="reused_empty"
    assert done["members"][0]["additional_file_backed_pages"]==0
    root=Q.Path(done["folder"]);j=json.loads((root/"proof"/"000.json").read_text())
    assert Q.restore_entry((root/"candidates"/"default.xbe").read_bytes(),j)==workspace
    assert source.read_bytes()==workspace
    assert X.restore(workspace,allocator)==initial


def test_attacker_owned_diagnostic_workspace_does_not_get_overwritten(tmp_path,monkeypatch):
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch)
    src=game/"default.xbe"
    raw,_,_=X.shared_workspace(src,Q.COMPONENTS,helper=helper,runner=fake,capacity=8192)
    src.write_bytes(raw)
    scope=I.PreparedTarget("default.xbe",targets[0].title_id,
                           hashlib.sha256(raw).hexdigest())
    monkeypatch.setattr(Q,"current_prepared_targets",lambda *a:(scope,))
    result=build(folder,s,helper)
    assert result["generated"]==0 and result["blocked"]==1
    assert src.read_bytes()==raw


def test_generated_entry_executes_in_unicorn_without_changing_game_registers(
        tmp_path,monkeypatch):
    """Exercise the *actual generated candidate* rather than an isolated stub.

    This is x86 instruction-level evidence only, NOT an Xbox game boot.
    It stops immediately at the original entry before running game code.
    """
    u=pytest.importorskip("unicorn")
    from unicorn import x86_const as C
    folder,game,s,targets,helper=setup(tmp_path,monkeypatch)
    result=build(folder,s,helper)
    assert result["generated"]==1
    path=Q.Path(result["folder"])
    candidate=(path/"candidates"/"default.xbe").read_bytes()
    journal=json.loads((path/"proof"/"000.json").read_text())
    x=Xbe(candidate)
    vm=u.Uc(u.UC_ARCH_X86,u.UC_MODE_32)
    vm.mem_map(0x10000,0x50000)
    vm.mem_map(0x90000,0x1000)
    for section in x.sections:
        if section.raw_size:
            vm.mem_write(section.vaddr,x.section_bytes(section))
    regs=(
        C.UC_X86_REG_EAX,C.UC_X86_REG_EBX,C.UC_X86_REG_ECX,
        C.UC_X86_REG_EDX,C.UC_X86_REG_ESI,C.UC_X86_REG_EDI,
        C.UC_X86_REG_EBP,
    )
    values=tuple(0x10203400+i*101 for i in range(len(regs)))
    for r,value in zip(regs,values):
        vm.reg_write(r,value)
    sp=0x90800
    vm.reg_write(C.UC_X86_REG_ESP,sp)
    vm.reg_write(C.UC_X86_REG_EFLAGS,0x246)
    vm.emu_start(x.entry_point,journal["original_entry_va"],count=64)
    assert vm.reg_read(C.UC_X86_REG_EIP)==journal["original_entry_va"]
    assert tuple(vm.reg_read(r) for r in regs)==values
    assert vm.reg_read(C.UC_X86_REG_ESP)==sp
    assert vm.reg_read(C.UC_X86_REG_EFLAGS)==0x246
    assert struct.unpack("<I",vm.mem_read(journal["counter_va"],4))[0]==1


def test_compact_workspace_via_actual_pinned_allocator_when_available(
        tmp_path,monkeypatch):
    """Use the exact Windows CI-built XboxImageXploder, not a mocked helper."""
    import os
    helper=os.environ.get("XBETUNE_TEST_XPLODER")
    if not helper:
        pytest.skip("Real pinned XboxImageXploder checked in Windows CI only")
    folder,game,s,targets,_=setup(tmp_path,monkeypatch)
    source=(game/"default.xbe").read_bytes()
    result=Q.prepare(folder,s,helper=helper)
    assert result["generated"]==1 and result["blocked"]==0
    path=Q.Path(result["folder"])
    candidate=(path/"candidates"/"default.xbe").read_bytes()
    j=json.loads((path/"proof"/"000.json").read_text())
    assert j["workspace_mode"]=="compact_new"
    assert len(candidate)==len(source)+8192
    assert Q.restore_entry(candidate,j)==source
    assert (game/"default.xbe").read_bytes()==source
