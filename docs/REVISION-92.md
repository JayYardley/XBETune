# Revision 92 — unified portable Windows suite

One release ZIP contains the three complete portable applications, each with its own isolated runtime tree, documentation and required helpers. The archive keeps the existing XBETune-Debug-windows-x64.zip name and includes START-HERE.txt. CI and local builds share a validated packaging script. CI publishes the combined ZIP and SHA256SUMS.txt only; previous releases are not modified. No BIOS or MCPX redistribution or change to optional managed tools. This revision changes packaging, not game patching behavior.
