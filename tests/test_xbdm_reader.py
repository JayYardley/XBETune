from io import BytesIO
from types import SimpleNamespace
import pytest
from xbetune.xbdm_reader import Monitor,DebugError,address

def test_read_only_protocol():
    m=Monitor("192.168.1.20")
    sent=[]
    m.sock=SimpleNamespace(sendall=sent.append)
    m.stream=BytesIO(b"202- multiline response follows\r\nname=default.xbe\r\n.\r\n")
    assert m.query("modules")==["name=default.xbe"]
    assert sent==[b"modules\r\n"]
    with pytest.raises(DebugError):m.query("setmem addr=0x10000 data=00")
    with pytest.raises(DebugError):m.query("threads\r\nreboot")
    assert len(sent)==1

def test_invalid_responses_and_public_addresses():
    with pytest.raises(DebugError):address("8.8.8.8")
    m=Monitor("127.0.0.1");m.sock=SimpleNamespace(sendall=lambda b:None)
    m.stream=BytesIO(b"414- access denied\r\n")
    with pytest.raises(DebugError,match="414"):m.query("threads")
    m.stream=BytesIO(b"202- follows\r\nunfinished")
    with pytest.raises(DebugError):m.query("modules")


def test_running_image_and_bounded_ini_binary():
    import struct
    m=Monitor("127.0.0.1");sent=[]
    m.sock=SimpleNamespace(sendall=sent.append)
    path=r"E:\Games\Example\Engine\game.xbe"
    ini=r"E:\Games\Example\xbetune.ini"
    raw=b"[xbetune]\n"
    m.stream=BytesIO(b"202- follows\r\ntimestamp=0x1234 checksum=0x5678\r\nname="+b'"'+path.encode()+b'"\r\n.\r\n203- binary follows\r\n'+struct.pack("<I",len(raw))+raw)
    assert m.running_image()==path
    assert m.read_xbetune_ini(ini)==raw
    assert sent==[b"xbeinfo running\r\n",('getfile name="'+ini+'"\r\n').encode()]
    for bad in (r"E:\..\xbetune.ini",r"E:\Games\other.ini",'E:\\foo"\r\nreboot\\xbetune.ini'):
        with pytest.raises(DebugError):m.read_xbetune_ini(bad)
    assert len(sent)==2

def test_remote_binary_bounds():
    import struct
    for length,body in ((99,b""),(4,b"ab")):
        m=Monitor("127.0.0.1");m.sock=SimpleNamespace(sendall=lambda b:None,close=lambda:None)
        m.stream=BytesIO(b"203- follows\r\n"+struct.pack("<I",length)+body)
        with pytest.raises(DebugError):m.read_xbetune_ini(r"E:\Game\xbetune.ini",limit=8)
        assert m.sock is None
