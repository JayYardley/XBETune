"""Offline-first patch testing policy. Not a network detector or blocker."""

WARNING = ("Offline testing only. Do not use experimental patches on Insignia or public multiplayer. "
           "FPS, timing and clock changes can disrupt synchronization and affect everyone in a lobby "
           "(for example, Halo 2 at 60 FPS). Use the original, unmodified game and stock clocks for online play.")
HARDWARE_WARNING = ("Experimental hardware boost: physical Xbox only. Higher clocks can cause heat, "
                    "instability or hardware damage. Faster fan settings are not proof of safe cooling. "
                    "Use independently validated hardware-specific settings and restore normal clocks and fan control before online play.")
def notice():
    return {"online_compatibility":"unverified","recommended_use":"offline_only",
            "warning":WARNING,"network_blocking_implemented":False}
