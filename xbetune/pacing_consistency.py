"""Bounded debugger counter-window consistency metrics.

These are *not* frame times, FPS percentiles or 1% lows. Even the finest
window cannot reveal individual presentation spacing between observations.
"""
import math
from statistics import median
from .patch import PatchError

WINDOW_COUNT=20
INTERVAL_SECONDS=.5
MIN_GAP=.35
MAX_GAP=2.0
MAX_READ_SECONDS=.10

def validated(windows):
    if not isinstance(windows,list) or len(windows)!=WINDOW_COUNT:raise PatchError("Expected twenty complete consistency windows")
    result=[]
    for w in windows:
        if not isinstance(w,dict):raise PatchError("Invalid consistency window")
        n=w.get("calls");lo=w.get("lower_calls_per_second");hi=w.get("upper_calls_per_second");rate=w.get("calls_per_second");dt=w.get("elapsed_seconds")
        if type(n)!=int or not 0<=n<=0xffffffff or not all(type(v) in (float,int) and math.isfinite(v) for v in (lo,hi,rate,dt)) or not MIN_GAP<=dt<=MAX_GAP or not 0<=lo<=rate<=hi:
            raise PatchError("Invalid consistency observation")
        if not math.isclose(rate,n/dt,rel_tol=1e-9,abs_tol=1e-9) or (n==0 and (lo!=0 or hi!=0)):
            raise PatchError("Inconsistent counter arithmetic")
        if n and (lo<=0 or hi<=0):raise PatchError("Nonzero count with invalid rate bounds")
        # Bounds must represent feasible endpoint uncertainty under the
        # sampling profile; don't accept arbitrary optimistic precision.
        if n and (n/hi<MIN_GAP-1e-9 or n/lo>MAX_GAP+1e-9 or n/lo-n/hi>2*MAX_READ_SECONDS+1e-9):
            raise PatchError("Invalid timing uncertainty bounds")
        result.append({k:w[k] for k in ("calls","elapsed_seconds","calls_per_second","lower_calls_per_second","upper_calls_per_second")})
    return result

def summarize(windows):
    w=validated(windows);rates=[v["calls_per_second"] for v in w]
    med=median(rates)
    # A low-activity observation requires the entire window's plausible
    # rate to be under half the median of the lower bounds.
    median_low=median(v["lower_calls_per_second"] for v in w)
    low=sum(v["upper_calls_per_second"]<.5*median_low for v in w) if median_low>0 else 0
    zero=sum(v["calls"]==0 for v in w)
    longest=run=0
    for v in w:
        if v["calls"]==0:run+=1;longest=max(longest,run)
        else:run=0
    return {"window_count":len(w),"median_calls_per_second":med,
            "min_window_calls_per_second":min(rates),"max_window_calls_per_second":max(rates),
            "median_absolute_deviation":median(abs(v-med) for v in rates),
            "zero_call_windows":zero,"longest_zero_window_run":longest,"low_activity_windows":low,
            "observed_seconds":sum(v["elapsed_seconds"] for v in w)}

def compare(baseline,modified):
    a=summarize(baseline);b=summarize(modified)
    # Conservative advisory only. Different durations, scenes or workload
    # can change these metrics; no automatic compatibility classification.
    flags=[]
    if b["zero_call_windows"]>a["zero_call_windows"]:flags.append("more_zero_call_windows")
    if b["low_activity_windows"]>a["low_activity_windows"]:flags.append("more_low_activity_windows")
    if b["median_absolute_deviation"]>a["median_absolute_deviation"]+2:flags.append("greater_window_rate_variability")
    return {"baseline":a,"modified":b,"flags":flags,
            "interpretation":"Counter-window activity only; not per-frame timing, display FPS or proof of stalls."}
