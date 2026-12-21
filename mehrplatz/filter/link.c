// SPDX-License-Identifier: Apache-2.0
/* Wird ausschließlich durch den privilegierten Plasma-Broker aufgerufen.
 * Kein bpffs-Pin. Broker und Eingabewächter halten den Link bis zum Abbau.
 * Der Kernel gibt ihn mit dem letzten Deskriptor frei. */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <linux/magic.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include "policy.h"

#define OBJ "/usr/libexec/yubirdp-plasma/slot.bpf.o"

int link_devices_v2(int rootfd, int sessionfd, unsigned int uid,
                    const unsigned int *nodes, unsigned int count)
{
    struct stat st;
    struct statfs fs;
    struct lease lease = {};
    if (geteuid() != 0 || uid < 1000 || uid == 65534 || uid == (unsigned int)-1 ||
        !valid_nodes(nodes, count) ||
        fstatfs(rootfd, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC ||
        fstatfs(sessionfd, &fs) || fs.f_type != CGROUP2_SUPER_MAGIC ||
        fstat(sessionfd, &st) || !S_ISDIR(st.st_mode) || !st.st_ino)
        return -1;
    lease.scope = st.st_ino;
    lease.uid = uid;
    lease.count = count;
    memcpy(lease.major_minor, nodes, 2 * count * sizeof(*nodes));
    struct bpf_object *obj = bpf_object__open_file(OBJ, NULL);
    if (!obj || libbpf_get_error(obj))
        return -1;
    int link = -1;
    /* Altes Objekt mit anderem Map-Layout bei Paketwechseln ablehnen. */
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "slot_devices_v2");
    if (prog && !bpf_object__load(obj))
    {
        unsigned int key = 0;
        struct lease check;
        int map = bpf_object__find_map_fd_by_name(obj, "leases");
        if (map >= 0 && !bpf_map_update_elem(map, &key, &lease, BPF_ANY) &&
            !bpf_map_freeze(map) && !bpf_map_lookup_elem(map, &key, &check) &&
            !memcmp(&check, &lease, sizeof(check)))
            link = bpf_link_create(bpf_program__fd(prog), rootfd, BPF_CGROUP_DEVICE, NULL);
    }
    bpf_object__close(obj);
    return link;
}
