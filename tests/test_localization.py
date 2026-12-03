from xbetune.localization import resolve,upstream_text
def test_system_language_resolution():
    assert resolve("auto",["es-MX","en-US"])=="es"
    assert resolve("auto",["fr-FR","pt-BR","en-US"])=="pt"
    assert resolve("auto",["ja-JP"])=="en"
    assert resolve("en",["es-ES"])=="en"
    assert resolve("pt",["en-NZ"])=="pt"
def test_upstream_translation_preserves_option_ids():
    game={"options":[{"id":"hd","label":"HD","info":"Original","default":True}],"memory":["Original"],"text":{"es":{"options":{"hd":{"label":"Alta definición","info":"Detalle"}},"memory":["Memoria"]}}}
    opt,mem=upstream_text(game,"es")
    assert opt[0]["id"]=="hd" and opt[0]["default"] is True and opt[0]["label"]=="Alta definición"
    assert mem==["Memoria"] and game["options"][0]["label"]=="HD"
    assert upstream_text(game,"pt")[0][0]["label"]=="HD"
