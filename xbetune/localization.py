"""UI language selection. Technical identifiers and data remain language-neutral."""
from pathlib import Path
import json
from PySide6 import QtCore
from .branding import display_name

LANGUAGES={"auto":"Automatic (system language)","en":"English","es":"Español","pt":"Português (Brasil)","fr":"Français","de":"Deutsch","it":"Italiano","nl":"Nederlands","pl":"Polski","ru":"Русский","uk":"Українська","tr":"Türkçe","zh-Hans":"简体中文","zh-Hant":"繁體中文","ja":"日本語","ko":"한국어","ar":"العربية","hi":"हिन्दी","id":"Bahasa Indonesia"}
_active="en"
_catalog={}
def resolve(preference,system_languages):
    if preference in LANGUAGES and preference!="auto":return preference
    for tag in system_languages:
        parts=str(tag).replace("_","-").lower().split("-")
        lang=parts[0]
        if lang=="zh":
            if "hant" in parts:return "zh-Hant"
            if "hans" in parts:return "zh-Hans"
            return "zh-Hant" if any(p in ("tw","hk","mo") for p in parts[1:]) else "zh-Hans"
        if lang in LANGUAGES and lang!="auto":return lang
    return "en"
def preference():
    p=str(QtCore.QSettings("xbetune","xbetune").value("language","auto"))
    return p if p in LANGUAGES else "auto"
def initialize():
    global _active,_catalog
    _active=resolve(preference(),QtCore.QLocale.system().uiLanguages())
    _catalog=load_catalog(_active)
    return _active
def load_catalog(language):
    if language=="en":return {}
    if language not in LANGUAGES or language=="auto":raise ValueError("Unsupported language")
    path=Path(__file__).resolve().parent/"locales"/(language+".json")
    return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
def active():return _active
def tr(text):return display_name(_catalog.get(text,text))
def set_preference(value):
    if value not in LANGUAGES:raise ValueError("Unknown language")
    s=QtCore.QSettings("xbetune","xbetune");s.setValue("language",value);s.sync()
def upstream_text(game,language=None):
    """Read original author translations without modifying patch definitions."""
    lang=language or active()
    localized=game.get("text",{}).get(lang,{})
    options=[]
    for original in game["options"]:
        text=localized.get("options",{}).get(original["id"],{})
        options.append({**original,"label":text.get("label") or original["label"],"info":text.get("info") or original.get("info","")})
    return options,localized.get("memory") or game.get("memory",[])
