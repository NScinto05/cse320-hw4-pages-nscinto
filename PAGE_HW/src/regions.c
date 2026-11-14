#include <assert.h>
#include <string.h>

#include "vm.h"

/* TODO return values are placeholders: NULL for no region, false for an
 * unavailable range, and SF_VM_INVALID_ADDRESS for an unsuccessful operation.
 * Implement the full contracts in vm.h, leaving outputs unchanged on failure.
 */

const sf_vm_region_t *sf_vm_find_region(const sf_vm_t *vm, sf_va_t va)
{
    // Return the reservation containing va, or NULL if none exists.
    for (size_t i = 0; i < vm->region_count; ++i) {
        const sf_vm_region_t *region = &vm->regions[i];
        sf_va_t end = region->start + region->pages * SF_PAGE_SIZE;
        if (va >= region->start && va < end) return region;
        if (va < region->start) break;
    }
    return NULL;
}

bool sf_vm_range_available(sf_vm_t *vm, sf_va_t start, size_t pages)
{
    // Check range validity and overlap with reservations or present mappings.

    if (start < SF_USER_VA_BASE || start >= SF_VA_LIMIT || sf_va_page_offset(start) || !pages) 
        return false;
    sf_va_t available_bytes = SF_VA_LIMIT - start;
    if (pages > available_bytes / SF_PAGE_SIZE) return false;

    sf_va_t end = start + (sf_va_t)pages * SF_PAGE_SIZE;

    for (size_t i = 0; i < vm->region_count; ++i) {
        const sf_vm_region_t *region = &vm->regions[i];
        sf_va_t region_end = region->start + (sf_va_t)region->pages * SF_PAGE_SIZE;
        if (region->start >= end) break;
        if (start < region_end && region->start < end) return false;
    }

    sf_va_t mapped_va;
    return sf_vm_next_mapped_page(vm, start, end, &mapped_va) == SF_VM_PAGE_FAULT;
}

sf_vm_result_t sf_vm_alloc(
    sf_vm_t *vm, size_t pages, uint64_t permissions, sf_vm_region_t *out_region
)
{
    // Reserve the leftmost fitting range and assign a new allocation ID.
    // Do not allocate physical frames.
    if (!pages || pages > (SF_VA_LIMIT - SF_USER_VA_BASE) / SF_PAGE_SIZE) return SF_VM_INVALID_ADDRESS;
    if (!sf_permissions_valid(permissions)) return SF_VM_PROTECTION_FAULT;
    if (vm->region_count >= SF_VM_MAX_REGIONS || vm->next_allocation_id > INT64_MAX) 
        return SF_VM_OUT_OF_MEMORY;

    sf_va_t len = (sf_va_t)pages * SF_PAGE_SIZE;
    sf_va_t cand = SF_USER_VA_BASE;    

    while (cand <= SF_VA_LIMIT - len) {
        sf_va_t end = cand + len;
        bool overlap = false; 

        for (size_t i = 0; i < vm->region_count; ++i) {
            const sf_vm_region_t *region = &vm->regions[i];
            sf_va_t region_end = region->start + (sf_va_t)region->pages *SF_PAGE_SIZE;
            if (region_end <= cand) continue;
            if (region->start >= end)  break; 
            cand = region_end;
            overlap = true;
            break;
        }
        if (overlap) continue;
        //if (i < vm->region_count && vm->regions[i].start < end) continue;
        sf_va_t mapped;
        sf_vm_result_t result = sf_vm_next_mapped_page(vm, cand, end, &mapped);

        if (result == SF_VM_INVALID_ADDRESS) return SF_VM_INVALID_ADDRESS;
        if (result == SF_VM_OK) { cand = mapped + SF_PAGE_SIZE; continue; }
        if (result != SF_VM_PAGE_FAULT) return result;
        break;
    }

    if (cand > SF_VA_LIMIT - len) return SF_VM_OUT_OF_MEMORY;

    sf_vm_region_t region = { .id = vm->next_allocation_id, .start = cand, 
        .pages = pages, .permissions = permissions };

    size_t pos = 0;
    while (pos < vm->region_count && vm->regions[pos].start < cand) pos++;

    for (size_t i = vm->region_count; i > pos; --i) vm->regions[i] = vm->regions[i - 1];

    vm->regions[pos] = region;
    vm->region_count++;
    vm->next_allocation_id++;

    *out_region = region;

    return SF_VM_OK;
}

sf_vm_result_t sf_vm_protect(
    sf_vm_t *vm, uint64_t allocation_id, uint64_t permissions
)
{
    // Update the reservation and its resident pages' permissions together.
    // Reject malformed resident entries before making changes.
    size_t idx = 0;
    for (;idx < vm->region_count && vm->regions[idx].id != allocation_id; idx++);

    if (idx == vm->region_count) return SF_VM_INVALID_ADDRESS;
    if (!sf_permissions_valid(permissions)) return SF_VM_PROTECTION_FAULT;

    sf_vm_region_t *region = &vm->regions[idx];

    sf_va_t start = region->start;
    sf_va_t end = start + (sf_va_t)region->pages * SF_PAGE_SIZE;

    sf_va_t cursor = start;
    while (cursor < end) {
        sf_va_t mapped;
        sf_vm_result_t result = sf_vm_next_mapped_page(vm, cursor, end, &mapped);
        if (result == SF_VM_PAGE_FAULT) break;
        if (result != SF_VM_OK) return result;

        sf_frame_t frame;
        uint64_t old_permissions; 
        result = sf_vm_lookup_page(vm, mapped, &frame, &old_permissions);
        if (result != SF_VM_OK) return result;
        cursor = mapped + SF_PAGE_SIZE;
    }

    cursor = start;
    while (cursor < end) {
        sf_va_t mapped;
        sf_vm_result_t result = sf_vm_next_mapped_page(vm, cursor, end, &mapped);
        if (result == SF_VM_PAGE_FAULT) break;
        if (result != SF_VM_OK) return result;

        result = sf_vm_protect_page(vm, mapped, permissions); 
        if (result != SF_VM_OK) return result;
        cursor = mapped + SF_PAGE_SIZE;
    }

    region->permissions = permissions;
    return SF_VM_OK;
}

sf_vm_result_t sf_vm_free(sf_vm_t *vm, uint64_t allocation_id)
{
    // Free a reservation by ID, including resident data and empty tables.
    // Visit resident mappings without scanning every reserved virtual page.
    size_t idx = 0;
    for (;idx < vm->region_count && vm->regions[idx].id != allocation_id; idx++);
    if (idx == vm->region_count) return SF_VM_INVALID_ADDRESS;

    sf_vm_region_t *region = &vm->regions[idx];

    sf_va_t start = region->start;
    sf_va_t end = start + (sf_va_t)region->pages * SF_PAGE_SIZE;

    unsigned char seen[SF_NUM_FRAME] = {0};

    sf_va_t cursor = start;
    while (cursor < end) {
        sf_va_t mapped;
        sf_vm_result_t result = sf_vm_next_mapped_page(vm, cursor, end, &mapped);
        if (result == SF_VM_PAGE_FAULT) break;
        if (result != SF_VM_OK) return result;

        sf_frame_t frame;
        uint64_t permissions;
        result = sf_vm_lookup_page(vm, mapped, &frame, &permissions);
        if (result != SF_VM_OK) return result;

        if (seen[frame]) return SF_VM_INVALID_ADDRESS;
        seen[frame] = 1;
        cursor = mapped + SF_PAGE_SIZE;
    }

    cursor = start;
    while (cursor < end) {
        sf_va_t mapped;
        sf_vm_result_t result = sf_vm_next_mapped_page(vm, cursor, end, &mapped);
        if (result == SF_VM_PAGE_FAULT) break;
        if (result != SF_VM_OK) return result;

        sf_frame_t frame;
        result = sf_vm_unmap_page(vm, mapped, &frame);
        if (result != SF_VM_OK) return result;
        if (!sf_frame_free(vm, frame)) return SF_VM_INVALID_ADDRESS;
        cursor = mapped + SF_PAGE_SIZE;
    }

    for (size_t i = idx; i + 1 < vm->region_count; ++i) vm->regions[i] = vm->regions[i + 1];
    vm->region_count--;

    memset(&vm->regions[vm->region_count], 0, sizeof(sf_vm_region_t));
        
    return SF_VM_OK;
}
