# Xfce lock observation

These two proposed changes target [xfce4-screensaver](https://gitlab.xfce.org/apps/xfce4-screensaver) master at `bd1477378e8d1a486e99b74bced34575002015c4`.
They are separate from the Fedora 4.20.2 packaging patches shipped in the pilot.

1. Copy the ConsoleKit session object path before releasing the D-Bus reply, and restore the ConsoleKit-only build. [Patch](0001-copy-consolekit-path-before-unref.patch) · [Proposed MR description](MR-consolekit.md)
2. Report confirmed lock transitions and provide an observation descriptor that expires on lock. Includes the native X11 integration test. [Patch](0002-publish-confirmed-lock-and-expire-unlocked-watches.patch) · [Proposed MR description](MR-lock-observation.md)

Use a fresh checkout of the pinned Xfce commit. Apply the files in the order listed in `series` with `git apply --index`, committing each change separately. The descriptions document the exercised configurations and remaining runtime coverage. The upstream source licenses apply to the patched files.
