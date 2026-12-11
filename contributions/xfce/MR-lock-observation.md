# Publish confirmed lock transitions and provide an expiring unlocked-session observer

A device service that needs to stop on screen lock must distinguish an active saver from a password lock. This change derives the state from the active screensaver manager and its confirmed lock. It handles a lock requested after saver activation, unlock after teardown, and shutdown of a still-locked daemon.

`org.xfce.ScreenSaver.WatchUnlocked()` returns a Unix FD for the current unlocked generation. Multiple callers may watch the same generation. A confirmed lock closes the daemon's socket pair before any logind write. Callers must treat any input, EOF or loss of the peer process as the end of their observation. On unlock a new call obtains a fresh generation. A new locker process is a distinct trust decision for clients.

The logind path addresses the calling process's session through `/org/freedesktop/login1/session/self`. The daemon publishes a confirmed local transition with a bounded call, retries a failed update and republishes its known state when logind or the system bus returns. A system bus error leaves the local lock in effect. Startup and shutdown do not publish an unobserved unlock.

The X11 integration test starts the built locker on Xvfb with two private D-Bus buses and a minimal logind peer. It checks watch peer credentials, saver-only activation, two observers, lock, unlock, a new generation and process exit while locked. The test makes no change to the user's real desktop. Its Fedora 45 run passed on master at `bd1477378e8d1a486e99b74bced34575002015c4`. The Wayland and elogind runtime paths remain untested.

OpenAI Codex assisted with the implementation, tests and preparation of this MR. [Xfce contribution policy](https://docs.xfce.org/contribute/dev/start#ai_llm_assisted_contribution_policy)