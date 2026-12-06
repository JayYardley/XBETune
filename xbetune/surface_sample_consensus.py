"""Track recurring pointer-free graphics graphs within one emulator boot."""
import json

class Consensus:
    def __init__(self):
        self.signature=None
        self.streak=0
    def observe(self,sample):
        rows=sample.get("render_targets") or []
        if not rows or sample.get("fault_flags") or sample.get("surface_graph_ambiguities"):
            self.signature=None;self.streak=0
        else:
            def normalize(values):
                return sorted(json.dumps(v,sort_keys=True,separators=(",",":")) for v in values)
            key=(tuple(normalize(rows)),tuple(normalize(sample.get("runtime_viewports") or [])))
            self.streak=self.streak+1 if key==self.signature else 1
            self.signature=key
        return self.streak
