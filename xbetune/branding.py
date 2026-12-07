"""Public branding only; never use display names as persistence identifiers."""
import re

PRODUCT_NAME="XBETune Suite"
APPLICATION_NAMES={
    "XBETune-Debug":PRODUCT_NAME,
    "diag-overlay-patcher":PRODUCT_NAME+" — Diagnostic Overlay Patcher",
    "xbetune-ini-editor":PRODUCT_NAME+" — INI Editor",
}
# Preserve translation keys and existing technical names.
_OLD=re.compile(r"(?<![\w./\\-])XBETune(?![\w./\\-]| Suite\b| \| Companion\b| Library\b)")
def display_name(text):
    return _OLD.sub(PRODUCT_NAME,text)
