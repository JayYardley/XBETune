Xbox HD Patcher v7.1 by mulzoffh
================================

What it does
------------
Adds or removes the HD and performance patches on a game's default.xbe, using a
checklist. The console's memory (64MB / 128MB / 256MB) is detected by the patched
game each time it starts, so one patched XBE works on every console.

The window is available in English, Spanish and Portuguese (Brazil). It starts in
the Windows language when available; change it with the Language box at the top.

How to use
----------
1. Unzip this folder anywhere on your PC (keep the "games" and "lang" folders next to
   the script).
2. Double-click "Start Xbox HD Patcher.bat".
3. Click Browse... and pick a default.xbe. It can be:
     - the ORIGINAL retail XBE (the recommended patches start ticked), or
     - an XBE saved by this patcher (the patches it already has start ticked).
4. Tick the patches you want. Untick a patch to remove it; untick everything to get
   the original XBE back.
5. Click "Save XBE...". The result is checked against the build verified offline
   before it is written. If you save over the file you opened, the previous file is
   first backed up as default.xbe.bak.
6. Copy the saved default.xbe to the console.

Supported games
---------------
4x4 EVO 2 (the XBE as it is on the disc, or the copy of it with a 16:9
           hex edit)
  - HD modes + memory auto-detect
      64MB:   720p, 16-bit colour (dithered), double buffering. The game fills
              almost all of the memory in a race (under 1MB stays free), so
              32-bit buffers do not fit.
      128MB+: 1080i if enabled in the dashboard (otherwise 720p), 32-bit
              colour, triple buffering, 2MB push buffer. If the buffers do
              not fit, it steps down to double buffering, then 720p.
              (Not tested on a 128MB console yet.)
      Real 16:9: the 3D view shows more to the sides instead of being
      stretched. Menus, text and loading screens keep their shape in the
      centre; in a race the HUD sits towards the left and right edges.
  - FPS / RAM overlay
  (No CPU speed fix: the game times itself with the console's fixed-rate
  timer, so it is already right on upgraded CPUs.)

Conker: Live and Reloaded
  - HD modes + memory auto-detect
      64MB:   720p, 16-bit colour (dithered), double buffering, 1MB push
              buffer (stock 768KB), main heap 3MB bigger (the frame buffers and
              the push buffer are taken from it). 32-bit buffers do not fit
              next to the game.
      128MB+: 720p, 32-bit colour, triple buffering (double if it does not
              fit), main heap 24MB bigger, 4MB push buffer.
              (Not tested on a 128MB console yet.)
      No 1080i: the frame rate is already below 60 at 720p.
      Menus, HUD, text, videos, loading screens, fades, the camera-cut blink,
      the iris wipe and the depth-of-field blur scaled from 640x480 to the
      full screen.
  - 60 FPS (instead of 30; each step timed from the screen refreshes, so the
    game speed stays right at any frame rate; busy scenes at 720p stay below 60)
  - FPS / RAM overlay
  - CPU speed fix (the game's timers assume a 733 MHz CPU; measures the real
    clock at startup so overclocked / upgraded CPUs such as 1.4 GHz are right)

Halo: Combat Evolved (NTSC: original release, revision 1, revision 2)
  - HD modes + memory auto-detect
      64MB:   720p, triple buffering (falls back to double if it does not fit),
              texture cache 14.25MB, videos on (intro in the smaller 4MB video mode).
      128MB+: 1080i if enabled in the dashboard (otherwise 720p), larger caches.
      Widescreen HUD and menus, scope ladders and chapter titles in the right place.
  - 60 FPS (frames interpolated between the game's 30 Hz ticks; game speed unchanged)
  - Performance tweaks (muzzle-flash lights without the shine pass, near-camera particle cap)
  - FPS / RAM overlay

OutRun 2006: Coast 2 Coast
  - HD modes + memory auto-detect
      64MB:   720p, 32-bit colour, double buffering (the game's own triple
              buffering does not fit; 16-bit colour is not an option: the
              scenery turns white with it). The game keeps everything in two
              fixed pools, so room is made like this: general pool 1MB
              smaller, graphics pool 1.9MB larger (0.9MB of that from the
              1.4MB of system memory the game leaves unused), push buffer
              1.5MB instead of 2.5MB. A frame that misses its screen refresh
              is shown at once instead of waiting for the next one, so the
              game does not drop to 30 FPS; such frames can tear.
      128MB+: 1080i if enabled in the dashboard (otherwise 720p), 32-bit
              colour, the game's own triple buffering and vsync, pools and
              push buffer as the game makes them. The frame buffers are
              taken from the upper 64MB when the game sets up the screen
              (the kernel's 64MB limit for that memory is lifted only for
              that moment). Steps down to double buffering, then 720p, then
              480p if the buffers cannot be had; runs as on a 64MB console
              if the upper memory cannot be used at all.
              (Not tested on a 128MB console yet.)
      The 3D view uses the game's own 16:9 cameras; menus and HUD are scaled
      from 640x480 to the full screen.
  - FPS / RAM overlay
  - CPU speed fix (the game counts its 60 steps per second with a 733 MHz
    clock and would run about 1.9x too fast at 1.4 GHz; the rate of the
    game's own counter is measured once. No change on a stock console, or
    with a BIOS that already corrects the game's clock)

Test Drive: Eve of Destruction
  - HD modes + memory auto-detect
      64MB:   720p, triple buffering, game heap 43.25MB, intro logo video skipped.
      128MB+: 1080i if enabled in the dashboard (otherwise 720p), stock 50MB heap.
  - FPS / RAM overlay
  - CPU speed fix (the game assumes a 733 MHz CPU and ran about 1.9x too fast at
    1.4 GHz; measures the real clock at startup. No change on a stock console)

Test Drive: Off-Road Wide Open
  - HD modes + memory auto-detect
      64MB:   720p, triple buffering, graphics pool 26.05MB.
      128MB+: 1080i if enabled in the dashboard (otherwise 720p). The graphics
              pool is taken from the upper 64MB at boot, as large as fits
              (up to 63.75MB, at least 35MB). (Not yet tested on a 128MB console.)
  - 60 FPS
  - FPS / RAM overlay
  - CPU speed fix (as for Eve of Destruction)

Forza Motorsport (first version: untouched disc XBE or HDD-ready XBE;
                  later version, XBE 0x46)
  - HD modes + memory auto-detect
      Later version (0x46): at 1080i on a 128MB console it has stopped with
      a disc error in one test (it works in the xemu emulator). If that
      happens, switch 1080i off in the dashboard to play at 720p.
      64MB:   720p, car texture budget 4.8MB smaller to fit the HD frame buffers.
      128MB+: 1080i if enabled in the dashboard (otherwise 720p), stock texture
              budget plus 16MB more texture memory. When the game starts, the
              frame buffers are reserved in the lower 64MB and the texture heap
              in the upper 64MB. (Not tested on a real 128MB console yet.)
      Menus, HUD, text, videos and the loading icon scaled from 640x480 to the
      full screen.
  - 60 FPS (time step from the screen refreshes, game speed unchanged down to
    20 FPS on stock, overclocked and upgraded CPUs)
  - FPS / RAM overlay

RalliSport Challenge 2
  - HD modes + memory auto-detect
      64MB:   720p, 16-bit colour (dithered), double buffering, stock 1MB
              push buffer. 32-bit buffers do not fit: the bigger tracks need
              almost all of the memory while they load.
      128MB+: 1080i if enabled in the dashboard (otherwise 720p), 32-bit
              colour, triple buffering, 2MB push buffer. Steps down to double
              buffering, then 720p, then 480p if the buffers do not fit.
              (Not tested on a 128MB console yet.)
      Menus, HUD, minimap, name tags and dust scaled from 640x480 to the full
      screen, terrain shadows at full resolution.
  - FPS / RAM overlay
  - CPU speed fix (the game assumes a 733 MHz CPU and would run about 1.9x too
    fast at 1.4 GHz; measures the real clock at startup. No change on a stock
    console)

HD modes need the HD AV pack with 720p / 1080i enabled in the dashboard
(Conker: 720p; 4x4 EVO 2 and OutRun 2006: 1080i on 128MB+ consoles only).

Overlay colours
---------------
  green  = frames per second
  blue   = lowest free system RAM since boot (MB)
  yellow = Test Drive games: lowest free game heap / graphics pool (MB)
           Conker: lowest free space in the game's main heap (MB)
           OutRun 2006: lowest free space in the game's graphics pool (MB)
           Forza, RalliSport Challenge 2, 4x4 EVO 2: free system RAM right
           now (MB)
  white  = OutRun 2006 only: lowest free space in the game's general pool (MB)

If Windows blocks the script
----------------------------
Right-click the .bat and .ps1 files > Properties > tick "Unblock", then try again.

Changes in v7.1
---------------
  - 4x4 EVO 2: the XBE as it is on the disc is accepted now, with the same
    patches (HD modes + memory auto-detect, FPS / RAM overlay). The file
    accepted until now turned out to be a copy of it with 10 bytes changed
    by a hex edit (both 4:3 values set to 16:9, both 88.0 values set to
    1.0). That edit does not make the game widescreen: it zooms four of the
    game's camera types in by a third and moves a fog setting and two
    wheel-effect settings. That copy is still accepted and patched exactly
    as before. The 10 bytes are left as they are in each file, so the disc
    XBE keeps the game's own camera, fog and wheel effects. The patched
    disc XBE has not been run on a console yet.

Changes in v7.0
---------------
  - New game: OutRun 2006: Coast 2 Coast (HD modes + memory auto-detect,
    FPS / RAM overlay, CPU speed fix). Tested at 720p on a 64MB console.
    The 128MB+ path (1080i or 720p with the game's triple buffering, frame
    buffers in the upper 64MB) is not tested on a 128MB console yet.

Changes in v6.3
---------------
  - CPU speed fix, all four games that have it (Conker, RalliSport
    Challenge 2, Test Drive: Eve of Destruction and Off-Road Wide Open): the
    clock is now measured through the game's own code, so the fix corrects
    the clock the game really gets. Some BIOSes (Cerbios with an upgraded or
    overclocked CPU) already rescale the clock a game reads; the fix of
    v5.1 - v6.2 measured the raw CPU instead and corrected a second time.
  - Test Drive: Off-Road Wide Open: with the CPU speed fix on such a
    console the game ran about 3x too fast at 30 FPS (one of the game's two
    clock reads went around the BIOS). Fixed. The fix now also corrects all
    900 copies of the game's clock constants, not one pair.
  - RalliSport Challenge 2: the fix also corrects two more of the game's
    clock constants (five in all).
  - When the clock a game reads is within 0.5% of the stock 733 MHz (a
    stock console, or a BIOS that already corrects games for a faster CPU),
    the fix changes nothing at all. Otherwise it corrects the game to the
    clock it really gets.
  - Files saved with the CPU speed fix by v5.1 - v6.2 open as an older
    build: patch the original again.

Changes in v6.2
---------------
  - FPS / RAM overlay, every game: the black box is narrower (3 digits wide
    instead of 5); it widens by itself when a number needs a fourth digit.
    Files saved with the overlay by earlier versions open as an older build:
    patch the original again to get the new box.
  - 4x4 EVO 2: 1080i on 128MB / 256MB consoles (32-bit colour, triple
    buffering, 2MB push buffer; steps down to double buffering, then 720p).
    64MB consoles stay at 720p. Not tested on a 128MB console yet.
  - Forza Motorsport, later version (0x46): 1080i is back on 128MB+ consoles,
    exactly as in the first version, so it can be tested on more consoles.

Changes in v6.1
---------------
  - Forza Motorsport: two more XBEs are accepted, with the same patches as
    before (HD modes + memory auto-detect, 60 FPS, FPS / RAM overlay). Both
    tested at 720p on a 64MB console.
      - The untouched disc XBE of the first version. (The file accepted until
        now is the same version with its media setting and one disc check
        already changed; both are left as they are in each file.)
      - The later version (XBE 0x46), back in. It stays at 720p on 128MB+
        consoles for now: 1080i stops with a disc error in this version and
        will be fixed later. Files of this version saved by v4.2 open as an
        older build.

Changes in v6.0
---------------
  - 4x4 EVO 2 added (HD modes + memory auto-detect, FPS / RAM overlay).
    720p in real 16:9 with the race HUD towards the screen edges. Tested on a
    64MB console.

Changes in v5.1
---------------
  - Conker: Live and Reloaded added (HD modes + memory auto-detect, 60 FPS,
    FPS / RAM overlay, CPU speed fix). Tested on a 64MB console. v5.0 was not
    released on its own, so both new games (Conker and RalliSport Challenge 2)
    arrive in this version.
  - "CPU speed fix" option (ticked by default) for every game that needs one:
    Conker, RalliSport Challenge 2, Test Drive: Eve of Destruction and
    Off-Road Wide Open. It measures the real CPU clock at startup, so
    overclocked and upgraded CPUs (such as 1.4 GHz) run at the right speed.
    Test Drive files saved by earlier versions open with it unticked; tick it
    and save again. (Halo and Forza do not need it: their game speed does not
    depend on the CPU clock.)

Changes in v5.0
---------------
  - RalliSport Challenge 2 added (HD modes + memory auto-detect, FPS / RAM
    overlay). Tested on a 64MB console.
  - Forza Motorsport: the later version (XBE 0x46) is taken out for now, until
    its 1080i problem on 128MB consoles is solved. The first version is
    unchanged (files saved by v4.2 open as before).

Changes in v4.2
---------------
  - Halo: the original NTSC release and revision 1 are supported too (same
    options as revision 2; the game code is identical, only the XBE certificate
    differs). The patcher tells the three releases apart by themselves.
  - Forza Motorsport (both versions), 60 FPS: each step is now timed from the
    screen refreshes instead of the CPU clock. The old timing assumed a 733 MHz
    CPU, so overclocked and upgraded consoles ran too fast (about 9% at 800 MHz,
    1.9x at 1.4 GHz).
  - Forza, 60 FPS: steps are smoothed when the frame rate moves around 30 FPS,
    and the game no longer slows down between 30 and 20 FPS (tested on a 64MB
    console, first version).
  - Forza files saved by earlier versions with 60 FPS ticked are recognised as
    older builds: open the original XBE and patch it again.

Changes in v4.1.1
-----------------
  - Forza Motorsport (both versions): the spinning turbo on loading screens is
    in the right place at 720p / 1080i (tested on a 64MB console, first version).
  - Forza Motorsport (both versions), 128MB+ consoles: the frame buffers and the
    texture heap are reserved when the game starts, to fix the "dirty disc"
    error at 1080i (not tested on a real 128MB console yet).
  - Forza files saved by v4 / v4.1 with HD ticked are recognised as older
    builds: open the original XBE and patch it again.

Changes in v4.1
---------------
  - Forza Motorsport: the later version (XBE 0x46, e.g. the Portuguese disc) is
    supported too.

Changes in v4
-------------
  - Forza Motorsport added.
  - Halo: 60 FPS is its own option (it used to be part of HD). Halo files saved by
    v3 open with both HD and 60 FPS ticked.
  - Test Drive games: the HD option also clears the XBE's 64MB-limit flag, so
    128MB / 256MB consoles give the game their full RAM. Test Drive files saved by
    v3 with HD ticked are recognised as older builds: open the original XBE and
    patch it again.
  - Window in English, Spanish and Portuguese (Brazil).

Changes in v3
-------------
  - Off-Road Wide Open: graphics pool +0.25MB on 64MB; much larger pool on 128MB+.

Version numbers
---------------
  x.1, x.2 ...  another version of a game that is already supported
  x.y.1 ...     fixes to games that are already supported
  6.0, 7.0 ...  a new game

Updating
--------
New games and options come as new files in the "games" folder, new window
languages as files in the "lang" folder; replace the folders (or the whole
patcher) with the newer version.
