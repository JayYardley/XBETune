XBETune INI Editor — provisional standalone utility

Extract the entire archive and launch xbetune-ini-editor.exe.
Drop an existing xbetune.ini (or numbered variant) onto the window,
or choose Open INI. Select an XBE, choose a preset or adjust actual CPU,
RAM, GPU and timing policy. Apply to every XBE if desired. Save changes
creates a numbered backup automatically. Save copy keeps the baked
filename and writes to a different folder. No XBE is modified.
Unknown sections, metadata and comments are retained. Only existing
supported hardware fields and standalone diagnostic probe enabled values
are editable. Static patches do not gain runtime behavior from INI edits.
Changing an existing test INI invalidates its recorded configuration hash;
use a deployed game copy or a new configuration-specific test instead.
No clock changes are performed. Offline tests only; do not use experimental
timing patches on Insignia/public multiplayer.

The format is provisional. Dashboard integration will be designed later.
Project: https://github.com/JayYardley/XBETune
Acknowledgements: Mulzoffh (Xbox HD Patcher), Grimdoomer (XboxImageXploder).
