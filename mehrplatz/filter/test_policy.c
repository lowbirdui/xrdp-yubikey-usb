// SPDX-License-Identifier: Apache-2.0
/* Test der gleichen Zugriffsentscheidung im Benutzerraum, ohne Kernelzugriff. */
#include <assert.h>
#include "policy.h"

int main(void)
{
    const unsigned int one[] = {189, 0};
    assert(!valid_nodes(0, 1));
    assert(!valid_nodes(one, 0));
    assert(!valid_nodes(one, SLOT_MAX_NODES+1));
    assert(valid_nodes(one, 1));
    assert(!valid_nodes((unsigned int[]){189, 1, 189, 1}, 2));
    assert(!valid_nodes((unsigned int[]){0, 1}, 1));
    assert(!valid_nodes((unsigned int[]){4096, 1}, 1));
    assert(!valid_nodes((unsigned int[]){1, 1u << 20}, 1));
    for (unsigned int i = 1; i <= 3; i++)
    {
        struct lease lease = {700 + i, 10000 + i, 0, {189,i, 238,2*i, 238,2*i+1, 13,64+i}};
        for (lease.count = 1; lease.count <= SLOT_MAX_NODES; ++lease.count)
        {
            assert(valid_nodes(lease.major_minor, lease.count));
            for (unsigned int j = 0; j < SLOT_MAX_NODES; ++j)
            {
                unsigned int major = lease.major_minor[2*j], minor = lease.major_minor[2*j+1];
                /* Auch nichtleere Restfelder dürfen fremde Geräte nicht sperren. */
                int unused = j >= lease.count;
                assert(permit(&lease, major, minor, lease.uid, lease.scope));
                assert(permit(&lease, major, minor, lease.uid, 0) == unused);
                assert(permit(&lease, major, minor, lease.uid, lease.scope+1) == unused);
                assert(permit(&lease, major, minor, 0, lease.scope) == unused);
                for (unsigned int k = 1; k <= 3; k++)
                    assert(permit(&lease, major, minor, 10000 + k, 700 + k) == (unused || k == i));
            }
            assert(permit(&lease, 1, 3, 0, 0));
        }
    }
    return 0;
}
