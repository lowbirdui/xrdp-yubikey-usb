# Upstream contributions

Two independent fixes target the FreeRDP fork's USB server feature branch. Each was compiled and tested separately on the branch that contains the implementation.

| Change | Upstream |
| --- | --- |
| Accept low interface IDs on negotiated device channels | [FreeRDP fork PR 1](https://github.com/congzhangzh/FreeRDP/pull/1) |
| Mark transfers on the default USB control pipe | [FreeRDP fork PR 2](https://github.com/congzhangzh/FreeRDP/pull/2) |

The [Xfce handoff](xfce/README.md) contains the ConsoleKit fix and the lock-observation feature rebased onto the canonical Xfce master. The Fedora packaging tree retains the separate patches used for the shipped release.
