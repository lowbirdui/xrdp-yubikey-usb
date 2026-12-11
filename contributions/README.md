# Upstream contributions

Two independent fixes target the FreeRDP fork's USB server feature branch. Each was compiled and tested separately on the branch that contains the implementation.

| Change | Upstream |
| --- | --- |
| Accept low interface IDs on negotiated device channels | [FreeRDP fork PR 1](https://github.com/congzhangzh/FreeRDP/pull/1) |
| Mark transfers on the default USB control pipe | [FreeRDP fork PR 2](https://github.com/congzhangzh/FreeRDP/pull/2) |

The xrdp framed dynamic-channel API targets the current devel branch. Its integration test runs two v2 channels and a v1 client against the built chansrv. [xrdp PR 3991](https://github.com/neutrinolabs/xrdp/pull/3991)

The [Xfce handoff](xfce/README.md) contains the ConsoleKit fix and the lock-observation feature rebased onto the canonical Xfce master. The Fedora packaging tree retains the separate patches used for the shipped release.
