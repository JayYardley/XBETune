import tempfile
from pathlib import Path
import unittest
from xbetune import debug_configuration as D, hardware_config as H, patch_config as P
from xbetune import memory_checkpoints as C, reports as R

A = "a"*64
B = "b"*64

def ledger(**kwargs):
    return {"schema":"xbetune-stage-sample-v1","patched_sha256":A,"mode":"memory_ledger",
            "allocator_ordinal":165,"events":2,"allocation_returns":2,"null_returns":0,
            "release_returns":0,"matched_releases":0,"fault_flags":0,"live_allocations":2,
            "observed_current_requested_bytes":8192,"observed_peak_requested_bytes":8192,
            "longest_completed_tsc_ticks":None,**kwargs}

def data(paths=("Engine/game.xbe",), defaults=None):
    rows = []
    for path in paths:
        meta = {"source_sha256":B,"patched_sha256":A,"patch_ids":["test"]}
        rows.append(P.single_row(path,meta))
    return P.render(rows,"xbetune.ini",hardware_defaults=defaults or H.stock())

class DebugConfigTests(unittest.TestCase):
    def test_scope_and_revision(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/"xbetune.ini"
            path.write_bytes(data(("Engine/game.xbe","Extras/game.xbe")))
            matches = D.matching(path,A,B)
            self.assertEqual(len(matches),2)
            scope=matches[0]
            self.assertEqual(D.clean(scope,A),scope)
            self.assertFalse(scope["remote_ini_verified"])
            self.assertIsNone(scope["effective_runtime_hardware"])
            self.assertEqual(D.matching(path,"c"*64),[])
            D.verify_local(path,scope)
            p=C.append(None,D.attach(ledger(),scope),"startup",same_run_attested=True)
            self.assertEqual(p["debug_configuration"],scope)
            self.assertFalse(R.add_memory_checkpoints({"patched_sha256":A},p))
            self.assertFalse(R.add_probe_sample({"patched_sha256":A},D.attach(ledger(),scope)))
            for other in (D.attach(ledger(),matches[1]),ledger()):
                with self.assertRaises(ValueError):
                    C.append(p,other,"menu",same_run_attested=True)
            path.write_bytes(data(defaults={**H.stock(),"ram_mb":128}))
            with self.assertRaises(ValueError):
                D.verify_local(path,scope)
            changed=D.matching(path,A,B)[0]
            self.assertNotEqual(scope["ini_sha256"],changed["ini_sha256"])
            with self.assertRaises(ValueError):
                C.append(p,D.attach(ledger(),changed),"menu",same_run_attested=True)

    def test_reader_limit_and_declaration(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"xbetune.ini"
            path.write_bytes(data(defaults={**H.stock(),"ram_mb":128})+b"; comment\n"*2000)
            scope=D.matching(path,A,B)[0]
            self.assertEqual(scope["declared_hardware"]["ram_mb"],128)
            self.assertEqual(scope["reference_reader_result"]["source"],"stock_fallback_reader_capacity")
            self.assertEqual(scope["reference_reader_result"]["values"]["ram_mb"],64)
            self.assertEqual(D.clean(scope,A),scope)

if __name__=="__main__":
    unittest.main()


class RemoteScopeTests(unittest.TestCase):
    def test_remote_scope(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"xbetune.ini"
            p.write_bytes(data())
            scope=D.matching(p,A,B)[0]
            loaded=r"E:\Games\Title\Engine\game.xbe"
            calls=[]
            def getfile(name):
                calls.append(name)
                return p.read_bytes()
            monitor=SimpleNamespace(running_image=lambda:loaded,read_xbetune_ini=getfile)
            before=D.observe_remote(monitor,scope)
            after=D.observe_remote(monitor,scope)
            self.assertEqual(calls,[r"E:\Games\Title\xbetune.ini"]*2)
            verified=D.verified_remote(scope,before,after)
            self.assertTrue(verified["remote_ini_verified"])
            self.assertIsNone(verified["effective_runtime_hardware"])
            self.assertEqual(D.clean(verified,A),verified)
            D.verify_local(p,verified)
            self.assertEqual(D.attach(ledger(),verified)["configuration_status"],"remote_ini_hash_and_running_path_matched")
            monitor.read_xbetune_ini=lambda _:b"wrong revision"
            with self.assertRaises(ValueError):D.observe_remote(monitor,scope)
            monitor.running_image=lambda:r"E:\Other\Extras\game.xbe"
            with self.assertRaises(ValueError):D.observe_remote(monitor,scope)
            with self.assertRaises(ValueError):D.verified_remote(scope,before,"different")


class ScopedReportTests(unittest.TestCase):
    def test_only_exact_sealed_configuration_attaches(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=Path(tmp)/"xbetune.ini"
            path.write_bytes(data())
            scope=D.matching(path,A,B)[0]
            sample=D.attach(ledger(),scope)
            report={"source_sha256":B,"patched_sha256":A}
            R.bind_configuration(report,{"name":"xbetune.ini","sha256":scope["ini_sha256"]},scope["relative_xbe"])
            self.assertTrue(R.add_probe_sample(report,sample))
            self.assertFalse(R.add_probe_sample(report,ledger()))
            p=C.append(None,sample,"startup",same_run_attested=True)
            self.assertTrue(R.add_memory_checkpoints(report,p))
            self.assertNotIn("debug_configuration",report["memory_checkpoints"])
            self.assertNotIn("relative_xbe",report["configuration_identity"])
            report["configuration_identity"]["ini_sha256"]="c"*64
            self.assertFalse(R.add_probe_sample(report,sample))
