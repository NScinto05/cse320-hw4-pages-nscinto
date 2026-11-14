#include <assert.h>
#include <string.h>

#include "vm.h"

/* SF_VM_INVALID_ADDRESS is a TODO failure placeholder.
 * Implement the result and ownership guarantees documented in vm.h.
 */

sf_vm_result_t sf_vm_handle_page_fault(
    sf_vm_t *vm, sf_va_t va, sf_vm_access_t access
)
{
    // Make a permitted, reserved page resident with zero-filled data.
    // Release acquired frames if mapping fails; do not perform the guest access.
    // If allocating the data frame succeeds but mapping fails, who releases that frame?
    uint64_t required = sf_access_permission(access);
    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT || !required) return SF_VM_INVALID_ADDRESS;

    const sf_vm_region_t *region = sf_vm_find_region(vm, va);
    if (!region) return SF_VM_INVALID_ADDRESS;
    if (!(region->permissions & required)) return SF_VM_PROTECTION_FAULT;

    sf_pa_t pa;
    sf_vm_result_t result = sf_vm_translate(vm, va, access, &pa);

    if (result != SF_VM_PAGE_FAULT) return result;

    sf_frame_t frame;
    if (!sf_frame_alloc(vm, &frame)) return SF_VM_OUT_OF_MEMORY;

    memset(&vm->data[frame * SF_PAGE_SIZE], 0, SF_PAGE_SIZE);

    result = sf_vm_map_page(vm, sf_va_page_base(va), frame, region->permissions);

    if (result != SF_VM_OK) { sf_frame_free(vm, frame); return result; }
    return SF_VM_OK;
}
