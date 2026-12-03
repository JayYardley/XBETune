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
