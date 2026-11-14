#include <assert.h>
#include <string.h>

#include "vm.h"

/* SF_VM_INVALID_ADDRESS is a TODO failure placeholder.
 * Implement the full contracts in vm.h; failed accesses must not transfer data.
 */

sf_vm_result_t sf_vm_read_word(sf_vm_t *vm, sf_va_t va, sf_word_t *result)
{
    // Validate the guest virtual address and reservation, resolve, then read.
    // Leave *result unchanged on failure.
    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT || va % sizeof(sf_word_t)) return SF_VM_INVALID_ADDRESS;
    const sf_vm_region_t *region = sf_vm_find_region(vm, va);
    if (!region) return SF_VM_INVALID_ADDRESS;
    if (!(region->permissions & SF_PTE_R)) return SF_VM_PROTECTION_FAULT;

    sf_pa_t pa;
    sf_vm_result_t status = sf_vm_resolve(vm, va, SF_VM_ACCESS_READ, &pa);
    if (status != SF_VM_OK) return status;

    memcpy(result, &vm->data[pa], sizeof(sf_word_t));
    return SF_VM_OK;

}
sf_vm_result_t sf_vm_write_word(sf_vm_t *vm, sf_va_t va, sf_word_t value)
{
    // Validate the guest virtual address and reservation, resolve, then write.
    if (va < SF_USER_VA_BASE || va >= SF_VA_LIMIT || va % sizeof(sf_word_t)) return SF_VM_INVALID_ADDRESS;
    const sf_vm_region_t *region = sf_vm_find_region(vm, va);
    if (!region) return SF_VM_INVALID_ADDRESS;
    if (!(region->permissions & SF_PTE_W)) return SF_VM_PROTECTION_FAULT;

    sf_pa_t pa;
    sf_vm_result_t status = sf_vm_resolve(vm, va, SF_VM_ACCESS_WRITE, &pa);
    if (status != SF_VM_OK) return status;

    memcpy(&vm->data[pa], &value, sizeof(sf_word_t));
    return SF_VM_OK;
}
