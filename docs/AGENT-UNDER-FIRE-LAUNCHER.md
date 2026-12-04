# Agent Under Fire executable routing case study

User-provided executable `70F48FE4.xbe` (680 KiB), certificate title `Agent Under Fire`, title ID `4541000D`, original SHA-256 `5aa97f2f6e77a5a9d9d7292afb85f02fd07d0716491f12cac033ec5eb77e3e28`. Only findings are retained; no original executable or original byte ranges are committed.

Mapped ASCII paths: D:\\DEFAULT.XBE (file offset 0x519C8), D:\\DRIVING.XBE (0x519E8), D:\\BOND.XBE (0x519F8). A four-slot pointer table at VA 0x62658 also includes a non-XBE loader sentinel. Code at VA 0x22140 loads a selected pointer through a scaled index; the loaded register is subsequently passed near a call. The exact call semantics and route selection are not runtime-verified. The executable also includes D3D and DSOUND sections: library presence is not proof it contains all gameplay. Only this one XBE was supplied; the actual on-disc filename and availability of the three targets are not established.

Regression coverage reproduces the general indexed-pointer pattern with synthetic bytes and checks rooted versus nested paths. No original game material is needed for CI. Missing targets remain advisory; analyze every supplied executable separately and preserve each path, arguments and configuration identity.

## Runtime injection feasibility

Direct inspection of the supplied original shows 105 kernel imports. NtClose (187), NtOpenFile (202), NtReadFile (219) are present; KeGetCurrentIrql (103) and XeImageFileName (326) are absent. The thunk terminator at file offset 0x511A4 is only four zero bytes followed immediately by nonzero game data: no room for extra imports in place. The section table ends at file offset 0x540 with only 20 contiguous zero bytes before existing metadata (less than one 56-byte header). The final `$$XTIMAGE` section has flags 0x38, so the current writable-tail expansion is also not suitable. These findings rule out the current limited structural injection methods for this sample; general table relocation or another independently validated approach is required. The game executable remains unchanged.
