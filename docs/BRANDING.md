# XBETune Suite identity

Canonical public brand: **XBETune Suite**. Native prototype executable:
XBETune-Suite-native.exe. The suite includes the automatic patcher,
diagnostic overlay patcher and INI editor; XBETune | Companion is a
separate project and is not renamed here.

Compatibility: keep legacy application IDs, executable and ZIP names,
update index, repo slug/URLs, Python module names, QSettings namespaces,
local app data, session/journal schemas, INI filenames, XBETune Library
remote directory and Xbox payload identifiers. Existing release assets
remain immutable; a future native release can introduce a new migration
channel after testing old updater interoperability. The HTML guide is
rebranded, but the historical PDF remains revision 78 until its existing
generation workflow runs on main. No change to existing hardware
evidence or third-party credits. No new Python features.

Legacy Windows EXEs retain their original filenames and internal names but
carry Suite product and file-description properties. Build identity JSON
also carries product_name; schema and application identifiers are unchanged.
Translation keys are unchanged; only visible translated strings are branded.
File version 0.7.0 development is a family label; exact revision/commit
remains in BUILD-IDENTITY.json. Native RC metadata identifies prototype 0.1.

New branded source-launcher aliases call the unchanged legacy launchers.
CI verifies actual Windows ProductName and OriginalFilename fields in all
three legacy EXEs and in the native prototype. No package IDs are renamed.
