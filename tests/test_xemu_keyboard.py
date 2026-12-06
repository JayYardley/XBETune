import tomllib
from xbetune.xemu_keyboard import config,environment,message,KEYS
def test_player_one_keyboard():
    d=tomllib.loads(config())["input"]
    assert d["bindings"]=={"port1":"keyboard","port2":"","port3":"","port4":""}
    assert d["auto_bind"] is False and d["background_input_capture"] is True
    assert d["keyboard_controller_scancode_map"]["lstick_up"]==8
def test_key_transport():
    assert message(KEYS["start"][1],True)==0x001c0001
    assert message(KEYS["start"][1],False)==0xc01c0001
    assert environment()["SDL_WINDOWS_RAW_KEYBOARD"]=="0"
