/*
 * mirage-xen's grant table stubs (duniverse/mirage-xen/lib/bindings/gnttab.c,
 * as patched), built for the host so that the checks they make before any
 * hypercall can be tested. What solo5 would provide is defined here; nothing
 * the tests call reaches the hypercall page, which is not code here.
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

#include "gnttab.c"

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
