"""Required evidence and expected measurements. Case IDs are stable public aliases."""
from itertools import permutations

ACTORS = ("A", "B", "C")
SURFACES = ("usb", "hidraw", "input", "pcsc", "services", "app")
STAGES = ("setup", "initial", "reboot", "update", "removed", "final")
XFCE = "xfce-x11"
PLASMA = "plasma-wayland"
PLATFORMS = (XFCE, PLASMA)


def matrix(platform=XFCE):
    if platform not in PLATFORMS:
        raise ValueError("unknown-platform")
    cases = {}

    def add(stage, name, measurement, **expected):
        cases[f"{stage}.{name}"] = (stage, measurement, expected)

    add("setup", "platform", "actors", physical_windows_pcs=3, standard_accounts=3,
        distinct_test_keys=3, distinct_test_identities=3, distinct_vid_pid_pairs=1,
        extra_windows_clients=0, client_usb_agents=0, replacement_drivers=0)
    add("setup", "reference", "reference")
    add("setup", "shadow", "counters", separate_desktop=1, separate_listener=1,
        urbdrc_control_channels_opened=1, device_channels_opened=1, offers_accepted=1,
        attached_test_keys=1, completed_interface_operations=1)
    add("setup", "challenge", "challenge")
    add("setup", "build", "counters", fresh_checkouts=1, failed_software_tests=0,
        successful_software_suites=1, successful_rpm_builds=1, verified_binary_rpms=1,
        verified_source_rpms=1)

    add("reboot", "boot", "counters", guest_boot_id_changed=1, successful_guest_boots=1)
    add("update", "transaction", "transition")
    add("removed", "uninstall", "counters", installed_test_packages_after_removal=0,
        installed_project_configuration_files=0, remaining_bindings=0,
        successful_local_key_operations=3, successful_password_logins=3,
        resumed_desktops=3, successful_screen_locks=3)
    add("final", "reinstall", "transition")

    for stage in ("initial", "reboot", "update", "final"):
        desktop = dict(tls_connections=3, enforcing_guests=1, standard_accounts_without_sudo=3,
                       successful_password_logins=3, passwords_entered_per_login=1)
        if platform == PLASMA:
            add(stage, "desktop", "plasma-desktop", **desktop, distinct_plasma_wayland_desktops=3,
                distinct_kwin_processes=3, distinct_xrdp_channel_servers=3, resumed_desktops=3)
        else:
            add(stage, "desktop", "counters", **desktop, distinct_xfce_desktops=3, resumed_desktops=3)
        add(stage, "parallel", "parallel")
        for a in ACTORS:
            add(stage, f"usb.{a}", "interfaces", owner=a)
            add(stage, f"local.{a}", "counters", local_successes_before=1,
                local_successes_during=0, local_attempts_during=1, local_successes_after=1,
                remote_successes_during=1, unaffected_peers=2)
        for visitor, owner in permutations(ACTORS, 2):
            add(stage, f"isolation.{visitor}.{owner}", "isolation", visitor=visitor, owner=owner)

    for name in ("control-channel", "device-channel", "readiness", "fragmentation",
                 "partial-read", "partial-write", "timeout", "abort"):
        add("final", "protocol." + name, "counters", exercised_paths=1,
            correct_terminal_results=1, leaked_channels=0, unfinished_transfers=0)
    for name in ("unauthenticated", "stale-connection", "stale-reconnect", "wrong-ipc-peer",
                 "ambiguous-owner"):
        add("final", "binding." + name, "counters", denied_attempts=1,
            privileged_operations_performed=0, foreign_devices_opened=0)
    actions = {
        "unplug": dict(remaining_old_bindings=0, completed_old_transfers_after_release=0),
        "replug": dict(successful_new_owner_operations=1, reactivated_old_bindings=0),
        "lock": dict(successful_screen_locks=1, foreign_successes=0, remaining_old_bindings=0,
                     usable_old_handles_after=0, new_bindings_while_locked=0,
                     successful_new_owner_operations_after_unlock=1),
        "disconnect": dict(remaining_old_bindings=0, successful_local_operations=1),
        "reconnect": dict(preauth_bindings=0, resumed_desktops=1,
                          new_authenticated_bindings=1, successful_new_owner_operations=1),
        "logout": dict(remaining_old_bindings=0, successful_local_operations=1),
        "open-handles": dict(open_handles_before=1, usable_old_handles_after=0,
                             active_old_transfers_at_rebind=0),
        "race": dict(competing_bind_attempts=2, simultaneous_device_owners_max=1,
                     foreign_successes=0, orphaned_bindings=0),
        "network-loss": dict(remaining_old_bindings=0, usable_old_handles_after=0,
                             outstanding_old_transfers=0, successful_authenticated_recoveries=1),
        "component-loss": dict(remaining_old_bindings=0, usable_old_handles_after=0,
                               outstanding_old_transfers=0, successful_authenticated_recoveries=1),
    }
    for a in ACTORS:
        for action, expected in actions.items():
            add("final", f"cycle.{a}.{action}", "counters", unaffected_peers=2, **expected)
        add("final", f"recover.{a}", "parallel")
        for visitor, owner in permutations(ACTORS, 2):
            add("final", f"recover.{a}.isolation.{visitor}.{owner}", "isolation",
                visitor=visitor, owner=owner)
    for reviewer in ("one", "two"):
        add("final", "review." + reviewer, "review")
    return cases
