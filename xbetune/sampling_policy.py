"""Manual gameplay owns the end of the observation window."""
class SamplingPolicy:
    def __init__(self,manual=False):
        self.manual=bool(manual)
        self.focus_since=None
    def observe(self,now,foreground,verified):
        if self.manual:return False
        if not foreground or not verified:
            self.focus_since=None;return False
        if self.focus_since is None:self.focus_since=now
        if now-self.focus_since<2:return False
        self.manual=True
        return True
    def expired(self,now,deadline):
        return not self.manual and now>=deadline
    def auto_complete(self,ready):
        return not self.manual and ready
