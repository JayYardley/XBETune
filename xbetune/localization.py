"""UI language selection. Technical identifiers and data remain language-neutral."""
from pathlib import Path
import json
from PySide6 import QtCore

LANGUAGES={"auto":"Automatic (system language)","en":"English","es":"Español","pt":"Português (Brasil)"}
_active="en"
_catalog={}
def resolve(preference,system_languages):
    if preference in ("en","es","pt"):return preference
    for tag in system_languages:
        lang=str(tag).replace("_","-").split("-")[0].lower()
        if lang in ("en","es","pt"):return lang
    return "en"
def preference():
    p=str(QtCore.QSettings("xbetune","xbetune").value("language","auto"))
    return p if p in LANGUAGES else "auto"
def initialize():
    global _active,_catalog
    _active=resolve(preference(),QtCore.QLocale.system().uiLanguages())
    path=Path(__file__).resolve().parent/"locales"/(_active+".json")
    _catalog=json.loads(path.read_text(encoding="utf-8")) if path.is_file() and _active!="en" else {}
    return _active
def active():return _active
def tr(text):return _catalog.get(text,text)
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
