# XBETune: Test a patch from an existing XISO

## Simple path

1. Scan the original `default.xbe` and create a test candidate in the **720p Lab**.
2. Select **Build test disc from ISO / folder**.
3. Choose **Existing ISO / XISO**, then select the original game image.
4. Select an installed `xdvdfs` or `xdvdfs-cli` executable if XBETune doesn't find one.
5. Choose a new `.iso` filename (do not overwrite the original).
6. XBETune extracts and repacks the game in temporary storage, verifies the original XBE's SHA-256 against the Test Lab manifest and **reads `default.xbe` back out of the finished image** to check the patched SHA-256.
7. Launch the resulting XISO in xemu. Record whether it actually booted and how the video looked.

The original XISO is never modified. A source game-folder option remains available. Both xdvdfs routes check the resulting XBE; `extract-xiso` folder builds cannot make the same single-file readback promise and will be labelled accordingly.

**Tool requirement:** For *direct XISO input*, use an installed `xdvdfs` executable supporting `unpack`, `pack` and `copy-out`. Get it from the [xdvdfs project](https://github.com/antangelo/xdvdfs); the XBETune release does not bundle or silently download it. `extract-xiso` is still supported for *extracted-folder packing*.

## What this verifies and what it does not

- Verifies the input `default.xbe` is the exact revision used in the experiment manifest.
- Verifies the test XBE is unchanged since the experiment was generated.
- Verifies that, after packing, the new ISO **contains that patched XBE**, when using xdvdfs.
- Does *not* prove the game boots, reaches gameplay, displays 720p, or renders an internal 1280 × 720 scene.
- Screenshots and a 720p output mode alone are not proof of higher internal rendering resolution.

The **Record test result** dialog allows you to enter actual measured internal render-target dimensions and how you measured them. If you measured 640 × 480 while outputting 1280 × 720, that is recorded distinctly from a measured 1280 × 720 render. All such reports remain self-reported until independently corroborated.

## Safety and limitations

- Only work on game images you are authorized to use.
- Changes are built from a separate Test Lab XBE. The XISO source is read-only; temporary extracted files are deleted after each attempt.
- The output must be a new file, and a late output-path collision aborts publication.
- Direct image mode currently uses xdvdfs only, and needs temporary disk space for extraction plus the new ISO (roughly twice the original image size plus overhead).
- Untrusted or corrupt disc images may fail to unpack; do not treat an external extractor as a security sandbox.
- XDVDFS conversion may not preserve every characteristic of unusual disc dump formats. Make sure xemu boots the *new* disc image.
