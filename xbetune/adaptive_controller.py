"""Adaptive policy, independent of an as-yet-unverified guest actuator."""
from dataclasses import dataclass
import math
LADDER=((1280,720),(1152,648),(1024,576),(960,540))

@dataclass(frozen=True)
class Sample:
    generation:int
    sequence:int
    raster:tuple
    gpu_ms:float
    frame_ms:float
    complete:bool
    safe_boundary:bool
    state_verified:bool
    resources_verified:bool
    gpu_timing_verified:bool

class Controller:
    def __init__(self,target_fps=30,*,down_windows=3,up_windows=12,cooldown=4):
        if type(target_fps) not in (int,float) or not math.isfinite(target_fps) or not 15<=target_fps<=60:raise ValueError("Invalid frame target")
        if any(type(n)!=int or not 1<=n<=120 for n in (down_windows,up_windows,cooldown)) or up_windows<=down_windows:raise ValueError("Invalid hysteresis")
        self.budget=1000/target_fps;self.down=down_windows;self.up=up_windows;self.cooldown=cooldown
        self.generation=None;self.sequence=-1;self.current=None;self.pending=None;self.high=0;self.low=0;self.wait=0;self.disabled=False
    def observe(self,s):
        if not isinstance(s,Sample):raise ValueError("Expected measured sample")
        if type(s.generation)!=int or s.generation<0 or type(s.sequence)!=int or s.sequence<0:raise ValueError("Invalid sample identity")
        if self.generation!=s.generation:
            if self.generation is not None and s.generation<self.generation:return None
            self.generation=s.generation;self.sequence=-1;self.current=None;self.pending=None;self.high=self.low=self.wait=0;self.disabled=False
            if s.raster!=LADDER[0]:self.disabled=True;return None
        if self.disabled or s.sequence<=self.sequence:return None
        if self.sequence>=0 and s.sequence!=self.sequence+1:self.high=self.low=0
        self.sequence=s.sequence
        if not all(v is True for v in (s.complete,s.safe_boundary,s.state_verified,s.resources_verified,s.gpu_timing_verified)):
            self.high=self.low=0
            if self.pending is not None:self.disabled=True
            return None
        if s.raster not in LADDER or any(type(v) not in (int,float) or not math.isfinite(v) or v<=0 or v>1000 for v in (s.gpu_ms,s.frame_ms)):
            self.disabled=True;return None
        if self.pending is not None:
            if s.raster!=self.pending:self.disabled=True;return None
            self.current=s.raster;self.pending=None;self.wait=self.cooldown
        elif self.current is not None and s.raster!=self.current:
            self.disabled=True;return None
        else:self.current=s.raster
        if self.wait:
            self.wait-=1;self.high=self.low=0;return None
        high=s.gpu_ms>self.budget*1.08 and s.gpu_ms>=s.frame_ms*.75
        low=s.gpu_ms<self.budget*.70 and s.frame_ms<self.budget*1.02
        self.high=self.high+1 if high else 0;self.low=self.low+1 if low else 0
        i=LADDER.index(self.current);n=i
        if self.high>=self.down and i<len(LADDER)-1:n=i+1
        elif self.low>=self.up and i>0:n=i-1
        if i==n:return None
        self.pending=LADDER[n];self.high=self.low=0
        return self.pending

def capability():
    return {"policy_implemented":True,"supported_rasters":[list(v) for v in LADDER],
            "guest_actuator_installed":False,"reviewed_runtime_scale_trial_implemented":True,"bounded_response_hold_implemented":True,"repeated_response_requalification_implemented":True,"live_adaptive_verified":False,
            "requires":["verified_gpu_timing","safe_frame_boundary","effective_state","resource_generation","observed_raster_acknowledgment"]}
