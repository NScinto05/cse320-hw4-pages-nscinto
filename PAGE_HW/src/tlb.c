#include <assert.h>

#include "tlb.h"

/* TODO bodies are placeholders: lookup returns false without changing its
 * output, and void functions do nothing. Implement the contracts in tlb.h.
 */

void sf_tlb_flush(sf_tlb_t *tlb)
{
    // Invalidate every TLB entry.
    for (size_t i = 0; i < SF_TLB_ENTRIES; ++i) tlb->entries[i].valid = false;
}

bool sf_tlb_lookup(const sf_tlb_t *tlb, sf_va_t va, sf_tlb_entry_t *out_entry)
{
    // Check the indexed slot's validity and virtual-page tag.
    // On a hit, copy the entry and return true; on a miss, preserve the output.
    size_t idx = sf_tlb_index(va);
    const sf_tlb_entry_t *entry = &tlb->entries[idx];

    if (!entry->valid || entry->vpn != sf_tlb_vpn(va)) return false;

    *out_entry = *entry;
    return true;
}

void sf_tlb_insert(sf_tlb_t *tlb, sf_va_t va, sf_frame_t frame,
                   uint64_t permissions)
{
    // Cache the page's frame and permissions, replacing its indexed slot.
    size_t idx = sf_tlb_index(va);
    tlb->entries[idx].vpn = sf_tlb_vpn(va);
    tlb->entries[idx].frame = frame;
    tlb->entries[idx].permissions = permissions;
    tlb->entries[idx].valid = true;
}

void sf_tlb_invalidate(sf_tlb_t *tlb, sf_va_t va)
{
    // Invalidate the indexed entry only if its tag matches this page.
    size_t idx = sf_tlb_index(va);
    sf_tlb_entry_t *entry = &tlb->entries[idx];

    if (entry->valid && entry->vpn == sf_tlb_vpn(va)) entry->valid = false;
}
