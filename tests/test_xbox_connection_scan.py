from xbetune import xbox_connection_scan as S
from xbetune import companion_discovery as C
from xbetune import xbox_discovery as F

def adapters():
    return F.local_adapters([("Wi-Fi","192.168.8.14",24),
                             ("Ethernet (ICS)","192.168.137.1",24)])

def ftp_lead():
    return F.FtpLead("192.168.137.42","192.168.137.1",
                     "Ethernet (ICS)","192.168.137.0/24")

def companion_lead():
    return C.CompanionLead("192.168.137.42","192.168.137.1",
                           "Ethernet (ICS)","192.168.137.0/24")

def test_both_capabilities_are_independent_and_not_authenticated():
    seen=[]
    def ftp_scan(planned,*,stopped):
        seen.append(("ftp",len(planned)))
        return [ftp_lead()]
    def companion_scan(planned,*,stopped):
        seen.append(("live",len(planned)))
        return C.DiscoveryScan((companion_lead(),),())
    result=S.find_local(adapters(),ftp_scan=ftp_scan,companion_scan=companion_scan)
    assert sorted(seen)==[("ftp",2),("live",2)]
    assert result.ftp==(ftp_lead(),) and result.companion==(companion_lead(),)
    assert not result.failed_checks
    assert "possible dashboard FTP" in S.summary(result)
    assert "Pairing is not yet available" in S.summary(result)
    assert result.ftp[0].kind=="unverified_ftp_banner"
    assert result.companion[0].kind=="unverified_companion_hint"

def test_live_only_never_grants_transfer():
    result=S.find_local(adapters(),
        ftp_scan=lambda *a,**kw:[],
        companion_scan=lambda *a,**kw:C.DiscoveryScan((companion_lead(),),()))
    assert not result.ftp and len(result.companion)==1
    assert "no dashboard FTP" in S.summary(result)

def test_ftp_only_does_not_require_companion():
    result=S.find_local(adapters(),
        ftp_scan=lambda *a,**kw:[ftp_lead()],
        companion_scan=lambda *a,**kw:C.DiscoveryScan((),()))
    assert result.ftp and not result.companion
    assert "Companion was not detected" in S.summary(result)

def test_missing_or_failed_interface_retains_other_capability():
    def no_ftp(*args,**kwargs):
        raise OSError("blocked")
    result=S.find_local(adapters(),ftp_scan=no_ftp,
        companion_scan=lambda *a,**kw:C.DiscoveryScan((companion_lead(),),
                                            ("Wi-Fi: OSError",)))
    assert result.ftp==() and result.companion==(companion_lead(),)
    assert result.failed_checks==("FTP: OSError","Companion: Wi-Fi: OSError")
    assert "Companion hint" in S.summary(result)

def test_empty_cancelled_or_invalid_plan_refuses():
    called=[]
    def touching(*a,**kw):
        called.append(1)
        raise RuntimeError("must never run")
    assert S.find_local([],ftp_scan=touching,companion_scan=touching)==S.LocalScan()
    assert S.find_local(adapters(),stopped=lambda:True,
                        ftp_scan=touching,companion_scan=touching)==S.LocalScan()
    assert not called
    import pytest
    with pytest.raises(ValueError):
        S.find_local([object()])
    with pytest.raises(ValueError):
        S.summary(None)

def test_two_routes_with_same_ip_are_separate_leads():
    # Route scope cannot be discarded before cryptographic device identity.
    one=F.FtpLead("192.168.137.42","192.168.137.1","Ethernet",
                  "192.168.137.0/24")
    two=F.FtpLead("192.168.137.42","192.168.137.5","USB Ethernet",
                  "192.168.137.0/24")
    result=S.find_local(adapters(),
        ftp_scan=lambda *a,**kw:[one,two],
        companion_scan=lambda *a,**kw:C.DiscoveryScan((),()))
    assert len(result.ftp)==2
    assert result.ftp[0].source_address!=result.ftp[1].source_address
