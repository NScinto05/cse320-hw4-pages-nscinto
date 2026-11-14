#include "frame.h"
#include <string.h>

/* Keep all persistent metadata in allocator->state.
 * Its capacity is SF_FRAME_ALLOCATOR_STATE_SIZE bytes. Do not access guest bytes.
 * Required pointers are non-NULL; initialize the allocator before other calls.
 */

void sf_frame_allocator_init(sf_frame_allocator_t *allocator)
{
    // Initialize metadata so every frame, including frame 0, is free.
    // Reset any previous ownership state.
    memset(allocator->state, 0, sizeof(allocator->state));

}

bool sf_frame_allocator_alloc(
    sf_frame_allocator_t *allocator, sf_frame_t *out_frame
)
{
    // Allocate the lowest free frame, write its ID to *out_frame, and return true.
    // If none is free, return false without changing state or *out_frame.
    for (sf_frame_t i = 0; i < SF_NUM_FRAME; ++i)
        if (!allocator->state[i]) {
            allocator->state[i] = 1;
            *out_frame = i;
            return true;
        }
    return false;
}

bool sf_frame_allocator_free(sf_frame_allocator_t *allocator, sf_frame_t frame)
{
    // Mark an allocated frame free and return true.
    // For an invalid or already-free frame, return false without changes.
    if (frame >= SF_NUM_FRAME) return false;
    if (!sf_frame_allocator_is_allocated(allocator, frame)) return false;
    allocator->state[frame] = 0;
    return true;
}

bool sf_frame_allocator_is_allocated(
    const sf_frame_allocator_t *allocator, sf_frame_t frame
)
{
    // Return true if the frame is allocated, or false if free or invalid.
    // Do not change state.
    if (frame >= SF_NUM_FRAME) return false;
    return allocator->state[frame] != 0;
}

bool sf_frame_allocator_find_free_run(
    const sf_frame_allocator_t *allocator, size_t frame_count,
    sf_frame_t *out_first
)
{
    // Find the lowest start of frame_count consecutive free frames.
    // Write it to *out_first and return true, without allocating the frames.
    // For zero, oversized, or unsatisfiable requests, return false.
    // Leave *out_first unchanged on failure; never change allocator state.
    if (!frame_count || frame_count > SF_NUM_FRAME) return false;
    size_t run_len = 0;
    sf_frame_t run_st = 0;

    for (sf_frame_t i = 0; i < SF_NUM_FRAME; ++i) {
        if (!sf_frame_allocator_is_allocated(allocator, i)) {
            if (!run_len) run_st = i;
            run_len++;
            if (run_len == frame_count) { *out_first = run_st; return true; }
        } else run_len = 0; 
    }
    return false;
}

