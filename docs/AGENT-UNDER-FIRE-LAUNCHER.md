# Agent Under Fire executable routing case study

User-provided executable `70F48FE4.xbe` (680 KiB), certificate title `Agent Under Fire`, title ID `4541000D`, original SHA-256 `5aa97f2f6e77a5a9d9d7292afb85f02fd07d0716491f12cac033ec5eb77e3e28`. Only findings are retained; no original executable or original byte ranges are committed.

Mapped ASCII paths: D:\\DEFAULT.XBE (file offset 0x519C8), D:\\DRIVING.XBE (0x519E8), D:\\BOND.XBE (0x519F8). A four-slot pointer table at VA 0x62658 also includes a non-XBE loader sentinel. Code at VA 0x22140 loads a selected pointer through a scaled index; the loaded register is subsequently passed near a call. The exact call semantics and route selection are not runtime-verified. The executable also includes D3D and DSOUND sections: library presence is not proof it contains all gameplay. Only this one XBE was supplied; the actual on-disc filename and availability of the three targets are not established.

Regression coverage reproduces the general indexed-pointer pattern with synthetic bytes and checks rooted versus nested paths. No original game material is needed for CI. Missing targets remain advisory; analyze every supplied executable separately and preserve each path, arguments and configuration identity.
