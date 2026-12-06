"""Private, user-supplied xemu firmware profile; no network or report integration."""
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import shutil
import subprocess
import tempfile
from threading import Thread

from .xemu_runner import config_text
from .process_utils import quiet_process_kwargs


@dataclass(frozen=True)
class Firmware:
    mcpx: str = ""
    bios: str = ""
    hdd: str = ""
    eeprom: str = ""
    kind: str = "custom"

    def validated(self):
        if self.kind not in ("custom","oxos"):raise ValueError("Unknown firmware profile")
        if self.kind=="oxos":
            from .managed_xemu import verify_bios
            if self.mcpx or self.eeprom:raise ValueError("Managed firmware requires its isolated automatic EEPROM and no MCPX")
            verify_bios(self.bios)
        paths = {}
        for key, label, required in (("mcpx", "MCPX boot ROM", self.kind=="custom"),
                                      ("bios", "Flash BIOS", True),
                                      ("hdd", "Test hard disk image", True),
                                      ("eeprom", "EEPROM", False)):
            raw = getattr(self, key)
            if not raw and not required:
                continue
            try:
                if not raw:
                    raise ValueError()
                path = Path(raw).expanduser().resolve(strict=True)
                size = path.stat().st_size
                if not path.is_file() or size == 0:
                    raise ValueError()
                if key == "mcpx" and size != 512:
                    raise ValueError()
                if key == "bios" and size not in (256*1024, 512*1024, 1024*1024):
                    raise ValueError()
                if key == "eeprom" and size != 256:
                    raise ValueError()
                paths[key] = str(path)
            except (OSError, ValueError):
                raise ValueError("Select a readable " + label + " file of the expected size.") from None
        if len(set(paths.values())) != len(paths):
            raise ValueError("Select distinct files for each emulator input.")
        return Firmware(**paths,kind=self.kind)

    def evidence(self):
        if self.kind=="oxos":
            from .managed_xemu import VERSION,SHA256
            return {"kind":"oxos","version":VERSION,"release_sha256":SHA256,"retail_kernel_equivalent":False}
        return {"kind":"custom","retail_kernel_equivalent":False}


@contextmanager
def private_config(firmware, disc, ram=64, *, executable=None, hd_profile=False, keyboard=True, stopped=lambda:False, progress=lambda _:None):
    """Disposable config/firmware/EEPROM; HDD protected by the caller's -snapshot."""
    profile = firmware.validated()
    with tempfile.TemporaryDirectory(prefix="xbetune-firmware-") as folder:
        root = Path(folder)
        boot, flash, ee = root/"mcpx.bin", root/"bios.bin", root/"eeprom.bin"
        if profile.mcpx:shutil.copyfile(profile.mcpx, boot)
        shutil.copyfile(profile.bios, flash)
        if profile.eeprom:
            shutil.copyfile(profile.eeprom, ee)
        config = root/"xemu.toml"
        config.write_text(config_text(boot if profile.mcpx else "", flash, profile.hdd, ee, disc, ram)
                          + "\n[net]\nenable = false\n", encoding="utf-8")
        if hd_profile:
            from .xemu_eeprom import prepare_private
            prepare_private(ee,config,executable,stopped=stopped,progress=progress)
        if keyboard:
            from .xemu_keyboard import config as keyboard_config
            # EEPROM setup may rewrite the TOML; restore our own known config.
            config.write_text(config_text(boot if profile.mcpx else "", flash, profile.hdd, ee, disc, ram)
                              + "\n[net]\nenable = false\n"+keyboard_config(),encoding="utf-8")
        yield config


def launch_private(executable, disc, firmware, ram=64):
    """Start interactive xemu using the same private inputs as unattended testing."""
    exe, image = Path(executable).resolve(strict=True), Path(disc).resolve(strict=True)
    if not exe.is_file() or not image.is_file() or image.suffix.lower() not in (".iso", ".xiso"):
        raise ValueError("Select an existing xemu executable and ISO/XISO.")
    # Hold the context until xemu exits. A non-daemon waiter prevents premature
    # deletion of the configuration/firmware if the GUI exits first.
    context = private_config(firmware, image, ram, executable=exe, hd_profile=True)
    config = context.__enter__()
    try:
        process = subprocess.Popen([str(exe), "-config_path", str(config),
                                    "-dvd_path", str(image), "-snapshot", "-nic", "none"], **quiet_process_kwargs())
    except BaseException:
        context.__exit__(None, None, None)
        raise

    def cleanup():
        try:
            process.wait()
        finally:
            context.__exit__(None, None, None)

    Thread(target=cleanup, name="xbetune-xemu-cleanup", daemon=False).start()
    return process
