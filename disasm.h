#ifndef DISASM_H
#define DISASM_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Initialize the disassembler (call once at startup) */
int disasm_init(void);

/* Cleanup the disassembler (call at exit) */
void disasm_cleanup(void);

/* Check if a specific address contains a CALL instruction */
bool disasm_is_call(size_t address, size_t (*read_mem_func)(size_t, uint8_t*, size_t));

/* Get the length in bytes of the instruction at address */
size_t disasm_instruction_length(size_t address, size_t (*read_mem_func)(size_t, uint8_t*, size_t));

/* Check if there's a RET instruction in the given address range */
bool disasm_has_ret_in_range(size_t start_addr, size_t end_addr, size_t (*read_mem_func)(size_t, uint8_t*, size_t));

/* Find the first CALL instruction in the given range (returns address, or 0 if not found) */
size_t disasm_find_call(size_t start_addr, size_t search_range, size_t (*read_mem_func)(size_t, uint8_t*, size_t));

/* Disassemble and print instructions
 * address: where to start
 * count: number of instructions to disassemble
 * current_rip: highlight this address (pass 0 to disable)
 * get_source_line: callback to get source line info (can be NULL)
 */
typedef struct {
    char *file;
    uint64_t line;
} source_location_t;

void disasm_print(size_t address, 
                  int count, 
                  size_t current_rip,
                  size_t (*read_mem_func)(size_t, uint8_t*, size_t),
                  source_location_t* (*get_source_line)(uint64_t address));

void free_source_location_wrapper(source_location_t *loc) ;

#endif /* DISASM_H */