# Building a 720p Test Disc in XBETune

**This feature prepares an experiment for testing. It does not confirm that the
internal scene is rendered at 1280×720.**

1. Open an original `default.xbe` and run an analysis.
2. In **720p Lab**, review the evidence-backed variants and create a separate
   `.xbe` test file. Keep its `.xbetune-lab.json` manifest beside it.
3. Click **Build test disc (XISO)**. Select the *extracted, unmodified game
   folder* that contains that exact original `default.xbe`.
4. Select an output ISO file **outside that folder** and your own installed
   **xdvdfs** binary (or extract-xiso). XBETune checks the source and patched
   XBE SHA256 values against the Lab manifest before starting.
5. XBETune copies the game folder into a temporary directory, substitutes the
   patched XBE under the name `default.xbe`, and invokes the selected packer
   with an argument list (never a shell command). The XISO is saved as a new
   file, with a separate `.xbetune-xiso.json` report.
6. Click **Launch test disc in xemu**. If you just built a disc, that exact
   output is selected automatically, so you do not accidentally launch the
   original disc. Check actual gameplay, not just the emulator's output mode.
7. Record whether it boots, displays correctly, preserves projection and HUD,
   and whether the *internal* render target was independently measured.

## Requirements and important limitations

- You must own the game files and supply an extracted folder yourself.
- Install `xdvdfs` separately from <https://github.com/antangelo/xdvdfs>,
  using `xdvdfs pack <directory> <output.iso>`, or use XboxDev extract-xiso.
  XBETune does not download or redistribute those tools or game files.
- `xemu` loads an XISO with the `-dvd_path <iso>` option.
  Reference: <https://xemu.app/docs/cli/>.
- Staging makes copies rather than hardlinks. Large games need approximately
  **twice their extracted size in temporary free space**. The process runs on
  a worker thread so the GUI remains responsive.
- For safety, sources with symlinks or special files are rejected, output
  files are never overwritten, and source XBE hashes must match the manifest.
- The packing tool's exit code and output size are checked. **The XISO
  contents are not independently verified** after packaging.
- Screenshots from mismatched capture sizes cannot be compared numerically:
  the application will not silently resize one capture.
- An internal 720p framebuffer, correct projection, runtime stability and
  the correct console memory configuration are separate requirements.
  A 720p video signal or screenshot cannot prove them.

## Command line (advanced)

The legacy `xbetune xemu --game-dir ... --xbe ...` command still exists but its
`--xiso-cmd` option accepts only a recognized `xdvdfs pack {dir} {iso}` or
`extract-xiso -c {dir} {iso}` template, not arbitrary shell statements.
The GUI is recommended, because it also enforces test-manifest and original
XBE revision matching.
