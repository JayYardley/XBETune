# Display feature compatibility

Public implementation and technical references:
- https://github.com/Cxbx-Reloaded/Cxbx-Reloaded/blob/master/src/core/hle/D3D8/XbD3D8Types.h — Xbox presentation layout, format and multisampling constants (community implementation).
- https://xboxdevwiki.net/NV2A/Surface_Formats — framebuffer color and depth representations.
- https://alpyne.me/archive/dx8/directx_cpp/graphics/reference/cpp/d3d/structures/d3dpresent_parameters.htm — PC Direct3D 8.1 presentation rules; **not** authoritative Xbox compatibility rules.

The automatic test preflight now evaluates changed, decoded presentation immediates together. It blocks newly contradictory scan flags and unsupported destructive alpha/stencil/depth representation changes as conservative project policy. It warns about retained interlaced/SD pixel aspect flags, lockable backbuffer + AA, swap effect dependencies, backbuffer indices, mismatched manually created surfaces and nominal stock RAM pressure. A warning is not proof of incompatibility; absent evidence is not proof of safety. No flags, formats or other settings are silently rewritten by this checker.

Future research: Xbox-specific swap/resolve restrictions; explicit BufferSurfaces/DepthStencilSurface, render-state MSAA mode changes, frontbuffer/pitch/tiling constraints, field rendering, encoder and region restrictions, render-target/depth pairs, framebuffer textures, stencil and destination alpha consumers, readback, and presentation intervals. Verify rules using redistributable references and observed runtime behavior before promoting them to hard compatibility gates.


## Rendering dependency inventory

Named call-site evidence is now included in local preflight and bounded, address-free reports. Recognized stencil clears/enables, blend/alpha sampling state, explicit depth/render targets, backbuffer indices, dynamic index arguments, runtime AA state, copies/locks, tile setup and scaling calls flag affected experiments. A call-site observation is not evidence that a particular mode executes the call; missing symbol coverage is not evidence of absence. Destination-alpha factor decoding and inline NV2A state writes are not yet supported. Existing hard conversion safeguards remain intact.


## Inline GPU command leads

The analyzer also examines bounded sequences of contiguous decoded immediate stores for plausible NV2A command packets. Method identifiers and field encodings were cross-checked using the public xemu implementation (`hw/xbox/nv2a/nv2a_regs.h` and `pfifo.c`). No proprietary documentation is distributed. Only two or more complete recognized packets through a common non-stack register are considered; interior branch targets invalidate a candidate. These are conditional leads, not proof of GPU submission or active render-state configuration. Reports share counts, not code or addresses. No GPU commands are rewritten by this pass.


## Correlated inline surface layouts

A continuous same-subchannel command sequence with unique clip, format and pitch writes now yields a conditional local surface snapshot. Repeated layout methods or mixed channels are not correlated. The checker estimates minimum linear row capacity, including recognized horizontal multisample expansion, and flags a matching original-size surface whose unchanged pitch would be too small for a proposed width. Swizzled surfaces and unresolved zero depth pitch are excluded from row-capacity conclusions. Offsets are counted only; no overlap, DMA ownership or allocation extent is inferred. Exact layout values remain local; reports include only bounded aggregate counts. These observations are warnings, not permission to patch GPU commands.
