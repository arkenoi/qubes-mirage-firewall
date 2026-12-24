/*
 * mirage-xen's grant table stubs (duniverse/mirage-xen/lib/bindings/gnttab.c,
 * as patched), built for the host so that the checks they make before any
 * hypercall can be tested, and what they do to the grant table itself, here
 * an array, while the peer uses a grant. What solo5 would provide is defined
 * here; nothing the tests call reaches the hypercall page, which is not code
 * here.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

uint8_t solo5__xen_HYPERVISOR_SHARED_INFO[4096];
uint8_t solo5__xen_HYPERCALL_PAGE[4096];

void solo5__xen_get_gntmap_area(uint64_t *addr, size_t *size)
{
    *addr = 0;
    *size = 0;
}

#include "bindings.h"

/*
 * What Xen makes of the flags of a grant that is being ended, right before
 * each of the compare-and-exchanges: peer(round, flags), rounds from 1 on.
 */
static uint16_t (*peer)(int round, uint16_t flags);
static int rounds;

static uint16_t cmpxchg_beside_peer(uint16_t *ptr, uint16_t expected,
        uint16_t desired)
{
    rounds++;
    if (peer != NULL) *ptr = peer(rounds, *ptr);
    return atomic_sync_cmpxchgw(ptr, expected, desired);
}
#define atomic_sync_cmpxchgw cmpxchg_beside_peer
#include "gnttab.c"
#undef atomic_sync_cmpxchgw

/* maps the page now, and has done with it a million rounds later */
static uint16_t peer_maps(int round, uint16_t flags)
{
    if (round == 1) return flags | GTF_reading | GTF_writing;
    return round < 1000000 ? flags : flags & ~(GTF_reading | GTF_writing);
}

/* another value each time, a million times, and none of them in use */
static uint16_t peer_changes(int round, uint16_t flags)
{
    return round < 1000000 ? flags ^ GTF_PWT : flags;
}

/*
 * gnttab_test_end_access: Io_page.t -> int -> int * bool * int
 * Grants the page and ends it beside a peer: 0 one that does nothing, 1 one
 * that has mapped it, 2 and 3 as above. The compare-and-exchanges made, the
 * answer, and the grant's flags after it.
 */
value gnttab_test_end_access(value v_page, value v_peer)
{
    static grant_entry_v1_t table[NR_GRANT_TABLE_ENTRIES];
    const grant_ref_t ref = GNTTAB_NR_RESERVED_ENTRIES;
    value v;

    gnttab_table = table;
    gnttab_grant_access(ref, 1, (uint64_t)Caml_ba_data_val(v_page), false);
    if (Int_val(v_peer) == 1) table[ref].flags |= GTF_reading;
    peer = Int_val(v_peer) == 2 ? peer_maps
        : Int_val(v_peer) == 3 ? peer_changes : NULL;
    rounds = 0;
    bool ended = gnttab_end_access(ref);
    v = caml_alloc_tuple(3);
    Store_field(v, 0, Val_int(rounds));
    Store_field(v, 1, Val_bool(ended));
    Store_field(v, 2, Val_int(table[ref].flags));
    return v;
}

/* bindings.h declares these inline without an external definition. */
struct shared_info *SHARED_INFO(void);
struct vcpu_info *VCPU0_INFO(void);

bmap_allocator_t *bmap_init(uint64_t start_addr, size_t n_pages)
{
    (void)start_addr; (void)n_pages;
    abort();
}

void *bmap_alloc(bmap_allocator_t *alloc, size_t n)
{
    (void)alloc; (void)n;
    abort();
}

void bmap_free(bmap_allocator_t *alloc, void *addr, size_t n)
{
    (void)alloc; (void)addr; (void)n;
    abort();
}
