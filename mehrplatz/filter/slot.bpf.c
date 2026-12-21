// SPDX-License-Identifier: Apache-2.0
/* Nur für die belegten Geräteknoten der gebundenen Sitzung relevant.
 * Die Zuordnung wird vor dem Anhängen gesetzt und danach eingefroren.
 * Für systemd unter cgroup v2 liegt session-N.scope auf Ebene drei. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include "policy.h"

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __uint(map_flags, BPF_F_RDONLY_PROG);
    __type(key, __u32);
    __type(value, struct lease);
} leases SEC(".maps");

SEC("cgroup/dev")
int slot_devices_v2(struct bpf_cgroup_dev_ctx *ctx)
{
    __u32 key = 0;
    if ((ctx->access_type & 0xffff) != BPF_DEVCG_DEV_CHAR)
        return 1;
    const struct lease *lease = bpf_map_lookup_elem(&leases, &key);
    if (!lease || lease->scope == 0 || lease->uid == 0 || !lease->count || lease->count > SLOT_MAX_NODES)
        return 1; /* Keine Zuordnung installiert. ACL bleibt gesperrt. */
    return permit(lease, ctx->major, ctx->minor, (__u32)bpf_get_current_uid_gid(),
                  bpf_get_current_ancestor_cgroup_id(3));
}

char LICENSE[] SEC("license") = "Apache-2.0";
