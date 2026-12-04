# XBETune Beta 11.1 — Dependency preparation hotfix

Windows x64 portable prerelease. Extract all files from the ZIP into a new directory. Close the older version before opening this one.

- Fixes false missing-directory reports caused by slash-terminated binary fragments, as seen in the Phantom Crash test session.
- Unconfirmed relative directory literals and relative dynamic paths are advisory. Explicit disc paths and credible required files still undergo dependency checks. Advisory observations cannot exhaust the required-path inventory limit.
- The Retry preparing complete game button stays visible outside the scroll area. Full error details are available separately.
- Existing saved sessions, baseline reports and generated test executables are retained. Resume the existing session and retry the same test preparation; do not start a new session unnecessarily.

This fix does not establish that the Phantom Crash patch works on hardware. Actual missing files, changed hashes or incomplete media may still block preparation. The original executable is never overwritten. See [Beta 11 release notes](BETA-11.md).
