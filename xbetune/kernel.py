"""Partial xboxkrnl ordinal table (video/memory-relevant subset; unknown ordinals are reported numerically).
Ordinals recalled from XDK/xboxdev headers - verify against your own kernel export list before trusting."""
KERNEL_NAMES = {
    1: "AvGetSavedDataAddress", 2: "AvSendTVEncoderOption", 3: "AvSetDisplayMode", 4: "AvSetSavedDataAddress",
    14: "ExAllocatePool", 15: "ExAllocatePoolWithTag", 17: "ExFreePool",
    24: "ExQueryNonVolatileSetting", 29: "ExSaveNonVolatileSetting",
    103: "KeGetCurrentIrql", 187: "NtClose", 326: "XeImageFileName",
    99: "KeDelayExecutionThread", 126: "KeQueryPerformanceCounter", 127: "KeQueryPerformanceFrequency",
    165: "MmAllocateContiguousMemory", 166: "MmAllocateContiguousMemoryEx", 171: "MmFreeContiguousMemory", 181: "MmQueryStatistics",
    184: "NtAllocateVirtualMemory",
    190: "NtCreateFile", 199: "NtFreeVirtualMemory", 202: "NtOpenFile", 207: "NtQueryDirectoryFile", 219: "NtReadFile",
    322: "XboxHardwareInfo", 324: "XboxKrnlVersion",
}
VIDEO_RELEVANT = {"AvGetSavedDataAddress", "AvSendTVEncoderOption", "AvSetDisplayMode", "AvSetSavedDataAddress",
                  "ExQueryNonVolatileSetting", "ExSaveNonVolatileSetting"}
MEMORY_RELEVANT = {"MmAllocateContiguousMemory", "MmAllocateContiguousMemoryEx"}


def kname(ordinal: int) -> str:
    return KERNEL_NAMES.get(ordinal, f"ordinal_{ordinal}")

# parameter names from the XDK-style header (xbox.h) for stack-arg labelling of kernel calls
KERNEL_ARGS = {
    "ExAllocatePool": ["NumberOfBytes"],
    "ExAllocatePoolWithTag": ["NumberOfBytes", "Tag"],
    "ExFreePool": ["BaseAddress"],
    "MmFreeContiguousMemory": ["BaseAddress"],
    "MmAllocateContiguousMemory": ["NumberOfBytes"],
    "MmAllocateContiguousMemoryEx": ["NumberOfBytes", "LowestAcceptableAddress", "HighestAcceptableAddress", "Alignment", "ProtectionType"],
    "AvSetDisplayMode": ["RegisterBase", "Step", "DisplayMode", "SourceColorFormat", "Pitch", "FrameBuffer"],
    "AvSendTVEncoderOption": ["RegisterBase", "Option", "Param", "Result"],
    "ExQueryNonVolatileSetting": ["ValueIndex", "Type", "Value", "ValueLength", "ResultLength"],
}


# ExQueryNonVolatileSetting ValueIndex (EEPROM setting) names. Values 7, 10 and 0x104 were OBSERVED as immediates in a real
# language launcher (CDM_Launcher) and match the XDK; 8 (video), 9 (audio) and 0x103 (AV region) come from the same XDK table
# but are inferred, not observed. None of these are in the supplied header.
SETTING_NAMES = {7: "XC_LANGUAGE", 8: "XC_VIDEO", 9: "XC_AUDIO", 10: "XC_P_CONTROL_GAMES", 0x103: "XC_FACTORY_AV_REGION",
                 0x104: "XC_FACTORY_GAME_REGION"}
VIDEO_SETTINGS = {8, 0x103}


def setting_info(args):
    """args = traced stack args (last pushed first). -> (index or None, name or None, relevant_to_video: bool)"""
    idx = args[0] if args and isinstance(args[0], int) else None
    if idx is None:
        if args and isinstance(args[0], str) and args[0].startswith("dword ptr [ebp +"):
            return None, "wrapper (index forwarded from its caller)", False      # thin XAPI-style wrapper: not a query by itself
        return None, None, True                 # unknown index: could be the video setting
    return idx, SETTING_NAMES.get(idx, f"setting {idx:#x}"), idx in VIDEO_SETTINGS
