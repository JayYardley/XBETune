# Unattended emulator display

Windows automatic diagnostic runs request the pinned xemu display backend, not display-none. The child is started without activation and newly created visible top-level windows belonging to its PID are moved behind the other windows without minimizing them. This is best effort because SDL controls its own window creation. Manual launches are not changed. EEPROM generation still pauses the guest intentionally and can show black. Linux/macOS retain the existing display-less runner.

During a normal diagnostic, attempt up to three QMP screen dumps at 3, 15 and 35 seconds. Capture failure is not a game failure. A nonblack capture might be a dashboard, boot animation, emulator placeholder, menu or game. A black capture might be an intentional fade, missing render initialization, an unsupported capture path or a crash. Neither is native 720p or gameplay proof.

Settings > Open emulator screenshots and logs opens local evidence for the current session. Each run records the requested display backend, candidate and firmware identity, screen dimensions, near-black classification, bounded local log, GL renderer/version where available and selected warnings. Raw screenshots and logs are not automatically uploaded. JSON exports contain bounded metadata only. The local evidence directory remains after the temporary XISO is removed.

A weak but compatible GPU may slow execution; unsupported OpenGL or bad drivers can prevent initialization. Compare the unmodified full game in normal xemu, using the same firmware and video settings, with diagnostic runs before attributing black output to a patch.
