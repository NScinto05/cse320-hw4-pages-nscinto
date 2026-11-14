#include "pte.h"

/* Extract the 9-bit VPN index for the given page table level (0, 1, or 2)
 * from a virtual address.
 * See pte.h for geometry constants and README for VA layout.
 */
size_t sf_va_vpn(sf_va_t va, unsigned level)
{
    unsigned shift = SF_PAGE_SHIFT + level * SF_PT_INDEX_BITS;
    return (size_t)((va >> shift) & (SF_PT_ENTRIES - 1));
}

/* Return the byte offset within a page (low 12 bits of the virtual address). */
sf_va_t sf_va_page_offset(sf_va_t va)
{
    return va & (SF_PAGE_SIZE - 1);
}

/* Return the page-aligned base address by clearing the page offset bits. */
sf_va_t sf_va_page_base(sf_va_t va)
{
    return va & ~((sf_va_t)SF_PAGE_SIZE - 1);
}

/* Return the size of virtual address space covered by one entry at the given
 * level (4 KiB at level 0, 2 MiB at level 1, 1 GiB at level 2).
 */
sf_va_t sf_va_level_span(unsigned level)
{
    return (sf_va_t)SF_PAGE_SIZE << (level * SF_PT_INDEX_BITS);
}

/* Compute the byte offset in vm->data of a PTE within a page table frame.
 * Each frame is SF_PAGE_SIZE bytes. Each PTE is sizeof(sf_pte_t) bytes.
 */
sf_pa_t sf_pte_address(sf_frame_t table, size_t index)
{
    return (sf_pa_t)table * SF_PAGE_SIZE + index * sizeof(sf_pte_t);
}

/* Pack a frame number and flags into an sf_pte_t per the layout in pte.h. */
sf_pte_t sf_pte_make(sf_frame_t frame, uint64_t flags)
{
    return ((sf_pte_t)frame << SF_PTE_FRAME_SHIFT) | (flags & SF_PTE_FLAGS_MASK);
}

/* Extract the frame number from a PTE per the layout in pte.h. */
sf_frame_t sf_pte_frame(sf_pte_t pte)
{
    return (sf_frame_t)(pte >> SF_PTE_FRAME_SHIFT);
}

/* Extract the flag bits (lower SF_PTE_FRAME_SHIFT bits) from a PTE. */
uint64_t sf_pte_flags(sf_pte_t pte)
{
    return pte & SF_PTE_FLAGS_MASK;
}

/* Extract only the R/W/X permission bits from a PTE (does not include V bit). */
uint64_t sf_pte_permissions(sf_pte_t pte)
{
    return pte & SF_PTE_PERMISSIONS;
}

/* Return true if the PTE has the Valid bit (SF_PTE_V) set. */
bool sf_pte_is_present(sf_pte_t pte)
{
    return (pte & SF_PTE_V) != 0;
}

/* Validate a permission bitset:
 * 1. Must be non-zero (at least one of R/W/X)
 * 2. Must not contain bits outside R/W/X
 * 3. If W is set, R must also be set (W requires R)
 */
bool sf_permissions_valid(uint64_t permissions)
{
    if (!permissions) return false;
    if (permissions & ~SF_PTE_PERMISSIONS) return false;
    if ((permissions & SF_PTE_W) && !(permissions & SF_PTE_R)) return false;
    return true;
}

/* Map the access enum to the corresponding permission bit (R/W/X).
 * Invalid access kind returns 0.
 */
uint64_t sf_access_permission(sf_vm_access_t access)
{
    switch (access) {
        case SF_VM_ACCESS_READ:     return SF_PTE_R;
        case SF_VM_ACCESS_WRITE:    return SF_PTE_W;
        case SF_VM_ACCESS_EXECUTE:  return SF_PTE_X;
        default:                    return 0;
    }
}
