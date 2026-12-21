/* SPDX-License-Identifier: Apache-2.0 */
/* Nur der belegte Teil gehört zur geprüften Zuordnung. */
#define SLOT_MAX_NODES 4u

struct lease {
    unsigned long long scope;
    unsigned int uid;
    unsigned int count;
    unsigned int major_minor[2 * SLOT_MAX_NODES];
};

static inline int
valid_nodes(const unsigned int *nodes, unsigned int count)
{
    if (!nodes || !count || count > SLOT_MAX_NODES)
        return 0;
    for (unsigned int i = 0; i < count; ++i)
    {
        if (!nodes[2*i] || nodes[2*i] >= 4096 || nodes[2*i+1] >= (1u << 20))
            return 0;
        for (unsigned int j = 0; j < i; ++j)
            if (nodes[2*i] == nodes[2*j] && nodes[2*i+1] == nodes[2*j+1])
                return 0;
    }
    return 1;
}

static inline int
permit(const struct lease *policy, unsigned int major, unsigned int minor,
       unsigned int uid, unsigned long long scope)
{
    if (!policy || !policy->scope || !policy->uid)
        return 0;
    for (unsigned int i = 0; i < SLOT_MAX_NODES; ++i)
        if (i < policy->count && major == policy->major_minor[2*i] && minor == policy->major_minor[2*i+1])
            return uid == policy->uid && scope == policy->scope;
    return 1;
}
