# Display feature compatibility

Reference index requested by the project owner: https://jayxbox.com/CHM/help.php (not accessible during this development pass; Xbox XDK-specific rules still require verification against it).

Cross-checks:
- https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/master/src/core/hle/D3D8/XbD3D8Types.h — Xbox presentation layout, format and multisampling constants (community implementation).
- https://xboxdevwiki.net/NV2A/Surface_Formats — framebuffer color and depth representations.
- https://alpyne.me/archive/dx8/directx_cpp/graphics/reference/cpp/d3d/structures/d3dpresent_parameters.htm — PC Direct3D 8.1 presentation rules; **not** authoritative Xbox compatibility rules.

The automatic test preflight now evaluates changed, decoded presentation immediates together. It blocks newly contradictory scan flags and unsupported destructive alpha/stencil/depth representation changes as conservative project policy. It warns about retained interlaced/SD pixel aspect flags, lockable backbuffer + AA, swap effect dependencies, backbuffer indices, mismatched manually created surfaces and nominal stock RAM pressure. A warning is not proof of incompatibility; absent evidence is not proof of safety. No flags, formats or other settings are silently rewritten by this checker.

Future research: Xbox-specific swap/resolve restrictions; explicit BufferSurfaces/DepthStencilSurface, render-state MSAA mode changes, frontbuffer/pitch/tiling constraints, field rendering, encoder and region restrictions, render-target/depth pairs, framebuffer textures, stencil and destination alpha consumers, readback, and presentation intervals. Verify rules by source and XDK version before promoting them to hard compatibility gates.
