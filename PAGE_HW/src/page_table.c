#include <assert.h>
#include <string.h>
#include "vm.h"

sf_vm_result_t sf_vm_walk(
    sf_vm_t *vm, sf_va_t va, bool allocate, sf_pa_t *out_pte_pa
)
{

    /* Locate the bottom-level PTE slot, optionally creating missing tables.
     * Preserve existing state and release acquired frames if the walk fails.
     * See vm.h and the README for validation and result guarantees.
     */
    bool created_root = false;
    sf_frame_t created_frames[SF_PT_LEVELS - 1];
    sf_pa_t created_links[SF_PT_LEVELS - 1];
    sf_pte_t previous_ptes[SF_PT_LEVELS - 1];
    size_t created_count = 0;
    sf_frame_t path[SF_PT_LEVELS];
    size_t path_count = 0;
    sf_vm_result_t error = SF_VM_OK;

    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT) return SF_VM_INVALID_ADDRESS;

    if (vm->root_frame == SF_INVALID_FRAME) {
        if (!allocate) return SF_VM_PAGE_FAULT;
        sf_frame_t root; 
        if (!sf_frame_alloc(vm, &root)) return SF_VM_OUT_OF_MEMORY;

        memset(&vm->data[root * SF_PAGE_SIZE], 0, SF_PAGE_SIZE);

        vm->root_frame = root;
        created_root = true;

    } else {
        if (vm->root_frame >= SF_NUM_FRAME || 
                !sf_frame_allocator_is_allocated(&vm->frames, vm->root_frame)) 
            return SF_VM_INVALID_ADDRESS;
    }

    sf_frame_t curr = vm->root_frame;
    path[path_count++] = curr;
    for (int lvl = SF_PT_LEVELS - 1; lvl > 0; --lvl) {
        size_t idx = sf_va_vpn(va, (unsigned)lvl);
        sf_pa_t pte_pa = sf_pte_address(curr, idx);
        sf_pte_t pte = sf_vm_read_pte(vm, pte_pa);

        if (sf_pte_is_present(pte)) {
            sf_frame_t child = sf_pte_frame(pte);
            if (sf_pte_flags(pte) != SF_PTE_V || child >= SF_NUM_FRAME ||
                    !sf_frame_allocator_is_allocated(&vm->frames, child)) {
                error = SF_VM_INVALID_ADDRESS;
                goto rollback;
            }

            for (size_t i = 0; i < path_count; ++i) 
                if (path[i] == child) { error = SF_VM_INVALID_ADDRESS; goto rollback; } 

            curr = child;
            path[path_count++] = curr;
        } else {
            if (!allocate) { error = SF_VM_PAGE_FAULT; goto rollback; }

            sf_frame_t child;
            if (!sf_frame_alloc(vm, &child)) { error = SF_VM_OUT_OF_MEMORY; goto rollback; }

            memset(&vm->data[child * SF_PAGE_SIZE], 0, SF_PAGE_SIZE);

            created_frames[created_count] = child;
            created_links[created_count] = pte_pa;
            previous_ptes[created_count] = pte;
            created_count++;

            sf_vm_write_pte(vm, pte_pa, sf_pte_make(child, SF_PTE_V));

            curr = child;
            path[path_count++] = curr;
        }
    }

    *out_pte_pa = sf_pte_address(curr, sf_va_vpn(va, 0));
    return SF_VM_OK;
rollback:
    for (size_t i = created_count; i > 0; --i) {
        size_t j = i - 1;
        sf_vm_write_pte(vm, created_links[j], previous_ptes[j]);
        sf_frame_free(vm, created_frames[j]);
    }

    if (created_root) { sf_frame_free(vm, vm->root_frame); vm->root_frame = SF_INVALID_FRAME; }

    return error;
}

sf_vm_result_t sf_vm_map_page(
    sf_vm_t *vm, sf_va_t va, sf_frame_t frame, uint64_t permissions
)
{
    // Map an aligned virtual page to an allocated frame with valid permissions.
    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT || sf_va_page_offset(va)) return SF_VM_INVALID_ADDRESS;

    if (frame >= SF_NUM_FRAME || !sf_frame_allocator_is_allocated(&vm->frames, frame))
        return SF_VM_INVALID_ADDRESS;

    if (!sf_permissions_valid(permissions)) return SF_VM_PROTECTION_FAULT;

    sf_pa_t pte_pa;

    sf_vm_result_t result = sf_vm_walk(vm, va, true, &pte_pa);
    if (result != SF_VM_OK) return result;

    sf_pte_t pte = sf_vm_read_pte(vm, pte_pa);
    if (sf_pte_is_present(pte)) return SF_VM_ALREADY_MAPPED;

    sf_vm_write_pte(vm, pte_pa, sf_pte_make(frame, SF_PTE_V | permissions));
    return SF_VM_OK;

}

static bool leaf_uses_table_frame(const sf_vm_t *vm, sf_va_t va, sf_frame_t leaf_frame) {
    sf_frame_t curr = vm->root_frame;
    if (curr == leaf_frame) return true;

    for (int lvl = SF_PT_LEVELS - 1; lvl > 0; lvl--) {
        sf_pa_t pa = sf_pte_address(curr, sf_va_vpn(va, (unsigned)lvl));
        sf_pte_t pte = sf_vm_read_pte(vm, pa);

        curr = sf_pte_frame(pte);

        if (curr == leaf_frame) return true;
    }
    return false;
}

sf_vm_result_t sf_vm_lookup_page(
    sf_vm_t *vm, sf_va_t va, sf_frame_t *out_frame, uint64_t *out_permissions
)
{
    // Find a valid present leaf and return its frame and permissions.
    // Do not allocate, consult the TLB, or check a particular access kind.
    sf_pa_t pte_pa;
    sf_vm_result_t result = sf_vm_walk(vm, va, false, &pte_pa);
    if (result != SF_VM_OK) return result;

    sf_pte_t pte = sf_vm_read_pte(vm, pte_pa);

    if (!sf_pte_is_present(pte)) return SF_VM_PAGE_FAULT;
    sf_frame_t frame = sf_pte_frame(pte);
    uint64_t permissions = sf_pte_permissions(pte);

    if (frame >= SF_NUM_FRAME || !sf_frame_allocator_is_allocated(&vm->frames, frame) || !sf_permissions_valid(permissions)
             || sf_pte_flags(pte) != (SF_PTE_V | permissions) || leaf_uses_table_frame(vm, va, frame)) 
        return SF_VM_INVALID_ADDRESS;

    *out_frame = frame;
    *out_permissions = permissions;

    return SF_VM_OK;
}

sf_vm_result_t sf_vm_translate(
    sf_vm_t *vm, sf_va_t va, sf_vm_access_t access, sf_pa_t *out_pa
)
{
    // Translate a virtual address and check the requested access permission.
    uint64_t required = sf_access_permission(access);
    if (!required) return SF_VM_INVALID_ADDRESS;

    sf_frame_t frame;
    uint64_t permissions;

    sf_vm_result_t result = sf_vm_lookup_page(vm, va, &frame, &permissions);

    if (result != SF_VM_OK) return result;

    if (!(permissions & required)) return SF_VM_PROTECTION_FAULT;

    *out_pa = (sf_pa_t)frame * SF_PAGE_SIZE + sf_va_page_offset(va);

    return SF_VM_OK;
}

sf_vm_result_t sf_vm_resolve(
    sf_vm_t *vm, sf_va_t va, sf_vm_access_t access, sf_pa_t *out_pa
)
{
    // Resolve through the TLB and page table; handle a page fault and retry.
    // Follow vm.h for permission checks, retry limits, and statistics.
    uint64_t required = sf_access_permission(access);

    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT || !required) return SF_VM_INVALID_ADDRESS;

    sf_tlb_entry_t entry;

    if (sf_tlb_lookup(&vm->tlb, va, &entry)) {
        vm->stats.tlb_hits++;
        if (!(entry.permissions & required)) return SF_VM_PROTECTION_FAULT;
        *out_pa = (sf_pa_t)entry.frame * SF_PAGE_SIZE + sf_va_page_offset(va);
        return SF_VM_OK;
    }
    vm->stats.tlb_misses++;

    sf_frame_t frame;
    uint64_t permissions;
    sf_vm_result_t result = sf_vm_lookup_page(vm, va, &frame, &permissions);
    if (result == SF_VM_PAGE_FAULT) {
        vm->stats.page_faults++;
        result = sf_vm_handle_page_fault(vm, va, access);
        if (result != SF_VM_OK) return result;
        result = sf_vm_lookup_page(vm, va, &frame, &permissions);
    }
    if (result != SF_VM_OK) return result;
    sf_tlb_insert(&vm->tlb, va, frame, permissions);
    if (!(permissions & required)) return SF_VM_PROTECTION_FAULT;

    *out_pa = (sf_pa_t)frame * SF_PAGE_SIZE + sf_va_page_offset(va);
    return SF_VM_OK;
}

sf_vm_result_t sf_vm_protect_page(sf_vm_t *vm, sf_va_t va, uint64_t permissions)
{
    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT || sf_va_page_offset(va)) return SF_VM_INVALID_ADDRESS;
    if (!sf_permissions_valid(permissions)) return SF_VM_PROTECTION_FAULT;

    sf_frame_t frame;
    uint64_t old_permissions;
    sf_vm_result_t result = sf_vm_lookup_page(vm, va, &frame, &old_permissions);

    if (result != SF_VM_OK) return result;

    sf_pa_t pte_pa;
    result = sf_vm_walk(vm, va, false, &pte_pa);

    if (result != SF_VM_OK) return result;

    sf_vm_write_pte(vm, pte_pa, sf_pte_make(frame, SF_PTE_V | permissions));

    sf_tlb_invalidate(&vm->tlb, va);

    return SF_VM_OK;
}

static bool table_is_empty(const sf_vm_t *vm, sf_frame_t table) {
    for (size_t i = 0; i < SF_PT_ENTRIES; ++i) {
        sf_pa_t pa = sf_pte_address(table, i);
        sf_pte_t pte = sf_vm_read_pte(vm, pa);
        if (sf_pte_is_present(pte)) return false;
    }
    return true;
}

sf_vm_result_t sf_vm_unmap_page(sf_vm_t *vm, sf_va_t va, sf_frame_t *out_frame)
{
    // Remove the leaf, invalidate its TLB entry, and reclaim empty tables.
    // Return the data frame to the caller still allocated.
    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT || sf_va_page_offset(va)) return SF_VM_INVALID_ADDRESS;

    sf_frame_t frame;
    uint64_t permissions;

    sf_vm_result_t result = sf_vm_lookup_page(vm, va, &frame, &permissions);
    if (result != SF_VM_OK) return result;

    sf_frame_t tables[SF_PT_LEVELS];
    sf_pa_t links[SF_PT_LEVELS - 1];

    tables[2] = vm->root_frame;

    for (int lvl = SF_PT_LEVELS - 1; lvl > 0; --lvl) {
        sf_pa_t pa = sf_pte_address(tables[lvl], sf_va_vpn(va, (unsigned)lvl));
        links[lvl - 1] = pa;
        sf_pte_t pte = sf_vm_read_pte(vm, pa);
        tables[lvl - 1] = sf_pte_frame(pte);
    }

    sf_pa_t leaf_pa = sf_pte_address(tables[0], sf_va_vpn(va, 0));

    sf_vm_write_pte(vm, leaf_pa, 0);
    sf_tlb_invalidate(&vm->tlb, va);

    for (unsigned lvl = 0; lvl < SF_PT_LEVELS; ++lvl) {
        if (!table_is_empty(vm, tables[lvl])) break;
        if (lvl == SF_PT_LEVELS - 1) {
            sf_frame_free(vm, tables[lvl]);
            vm->root_frame = SF_INVALID_FRAME;
        } else {
            sf_vm_write_pte(vm, links[lvl], 0);
            sf_frame_free(vm, tables[lvl]);
        }
    }
    *out_frame = frame;
    return SF_VM_OK;
}


static sf_vm_result_t next_mapped_in_table(sf_vm_t *vm, sf_frame_t table, unsigned level, sf_va_t base,
    sf_va_t start, sf_va_t end, sf_frame_t path[SF_PT_LEVELS], sf_va_t *found) {
    unsigned depth = SF_PT_LEVELS - 1 - level;
    path[depth] = table;

    sf_va_t span = sf_va_level_span(level);
    size_t first = 0;

    if (start > base) first = (size_t)((start - base) / span);

    for (size_t i = first; i < SF_PT_ENTRIES; i++) {
        sf_va_t entry_base = base + i * span;

        if (entry_base >= end) break;

        if (entry_base + span <= start) continue;

        sf_pte_t pte = sf_vm_read_pte(vm, sf_pte_address(table, i));

        if (!sf_pte_is_present(pte)) continue;

        sf_frame_t child = sf_pte_frame(pte);

        if (child >= SF_NUM_FRAME || !sf_frame_allocator_is_allocated(&vm->frames, child))
            return SF_VM_INVALID_ADDRESS;

        // the frame must not be an ancestor table
        for (unsigned j = 0; j <= depth; j++) if (path[j] == child) return SF_VM_INVALID_ADDRESS;

        if (!level) {
            uint64_t perms = sf_pte_permissions(pte);

            if (!sf_permissions_valid(perms) || sf_pte_flags(pte) != (SF_PTE_V | perms))
                return SF_VM_INVALID_ADDRESS;

            *found = entry_base;
            return SF_VM_OK;
        }

        // intermediate entries must contain only V
        if (sf_pte_flags(pte) != SF_PTE_V) return SF_VM_INVALID_ADDRESS;

        sf_vm_result_t result = next_mapped_in_table(vm, child, level - 1, entry_base, 
                start, end, path, found);

        if (result != SF_VM_PAGE_FAULT) return result;
    }

    return SF_VM_PAGE_FAULT;
}


sf_vm_result_t sf_vm_next_mapped_page(
    sf_vm_t *vm, sf_va_t start, sf_va_t end, sf_va_t *out_va
)
{
    // Find the lowest mapped page in [start, end), skipping absent branches.
    if (start < SF_USER_VA_BASE || start > SF_VA_LIMIT || end < SF_USER_VA_BASE || end > SF_VA_LIMIT ||
            start > end || sf_va_page_offset(start) || sf_va_page_offset(end)) 
        return SF_VM_INVALID_ADDRESS;

    if (start == end || vm->root_frame == SF_INVALID_FRAME) return SF_VM_PAGE_FAULT;

    if(vm->root_frame >= SF_NUM_FRAME || !sf_frame_allocator_is_allocated(&vm->frames, vm->root_frame))
        return SF_VM_INVALID_ADDRESS;

    sf_frame_t path[SF_PT_LEVELS];
    sf_va_t found;

    sf_vm_result_t result = next_mapped_in_table(vm, vm->root_frame, SF_PT_LEVELS - 1, 
            0, start, end, path, &found);
    if (result == SF_VM_OK) *out_va = found;
    return result;
}
