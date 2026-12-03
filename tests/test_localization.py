from xbetune.localization import resolve,upstream_text
def test_system_language_resolution():
    assert resolve("auto",["es-MX","en-US"])=="es"
    # French and Japanese are now supported; preserve preference order.
    assert resolve("auto",["fr-FR","pt-BR","en-US"])=="fr"
    assert resolve("auto",["ja-JP"])=="ja"
    assert resolve("auto",["pt-BR","fr-FR","en-US"])=="pt"
    # Use actually unsupported locales to exercise the fallback path.
    assert resolve("auto",["is-IS","pt-BR","en-US"])=="pt"
    assert resolve("auto",["is-IS"])=="en"
    assert resolve("auto",[])=="en"
    assert resolve("en",["es-ES"])=="en"
    assert resolve("pt",["en-NZ"])=="pt"
def test_upstream_translation_preserves_option_ids():
    game={"options":[{"id":"hd","label":"HD","info":"Original","default":True}],"memory":["Original"],"text":{"es":{"options":{"hd":{"label":"Alta definición","info":"Detalle"}},"memory":["Memoria"]}}}
    opt,mem=upstream_text(game,"es")
    assert opt[0]["id"]=="hd" and opt[0]["default"] is True and opt[0]["label"]=="Alta definición"
    assert mem==["Memoria"] and game["options"][0]["label"]=="HD"
    assert upstream_text(game,"pt")[0][0]["label"]=="HD"


def test_extended_system_language_resolution():
    from xbetune.localization import LANGUAGES
    cases={"fr-CA":"fr","de-AT":"de","it-IT":"it","nl-BE":"nl","pl-PL":"pl","ru-RU":"ru","uk-UA":"uk","tr-TR":"tr","zh-CN":"zh-Hans","zh-SG":"zh-Hans","zh-TW":"zh-Hant","zh-HK":"zh-Hant","zh-Hant-CN":"zh-Hant","zh-Hans-TW":"zh-Hans","ja-JP":"ja","ko-KR":"ko","ar-SA":"ar","hi-IN":"hi","id-ID":"id"}
    for tag,expected in cases.items():assert resolve("auto",[tag,"en-US"])==expected
    for code in LANGUAGES:
        if code!="auto":assert resolve(code,["en-US"])==code
    assert resolve("auto",["sv-SE","de-DE"])=="de"
    assert resolve("invalid",["xx-XX"])=="en"

def test_all_language_catalogs_and_english_fallback(monkeypatch):
    from xbetune import localization as loc
    reference=loc.load_catalog("es")
    assert len(reference)==121
    for code in loc.LANGUAGES:
        if code in ("auto","en"):continue
        catalog=loc.load_catalog(code)
        assert set(catalog)<=set(reference)
        assert len(catalog)>=(121 if code in ("es","pt","fr","de") else 80)
        assert all(isinstance(v,str) and v.strip() for v in catalog.values())
        for key in ("Home","Settings","Language","Graphics Test Lab","1  Setup","4  Results"):
            assert key in catalog
        monkeypatch.setattr(loc,"_catalog",catalog)
        assert loc.tr("Settings")==catalog["Settings"]
        assert loc.tr("untranslated test sentinel")=="untranslated test sentinel"
