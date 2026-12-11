# Preserve the ConsoleKit session object path and restore the ConsoleKit build

The `GetCurrentSession` reply owns the string returned by libdbus. Copy its verified object path before releasing the reply. The existing logind branch already copies its ID while the message is alive.

In a ConsoleKit-only build of the current master, the message handler also uses a listener declaration hidden by the systemd conditional. Its throttle callback still expects the per-listener cookie. Restore the ConsoleKit declaration and its original 32-bit field so the relevant configuration can be built and checked.

The change targets `apps/xfce4-screensaver` master at `bd1477378e8d1a486e99b74bced34575002015c4`. Configure with `meson setup build-ck -Dsession-manager=consolekit -Dwayland=disabled -Ddocs=disabled` and build with `meson compile -C build-ck`. Testing the active session against a genuine ConsoleKit service remains open.

OpenAI Codex assisted with source changes, tests and preparation of this MR. [Xfce contribution policy](https://docs.xfce.org/contribute/dev/start#ai_llm_assisted_contribution_policy)