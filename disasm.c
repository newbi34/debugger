#include "disasm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <capstone/capstone.h>

csh cs_handle;
bool cs_initialized = false;

int disasm_init(void) {
    if (cs_initialized) {
        return 0;  // Already initialized
    }
    
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs_handle) != CS_ERR_OK) {
        printf( "Failed to initialise Capstone\n");
        return 1;
    }
    
    cs_option(cs_handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_initialized = true;
    
    printf("Capstone initialised\n");

    return 0;
}

void disasm_cleanup(void) {
    if (cs_initialized) {
        cs_close(&cs_handle);
        cs_initialized = false;
    }
}

bool disasm_is_call(size_t address, size_t (*read_mem_func)(size_t, uint8_t*, size_t)) {
    if (!cs_initialized || !read_mem_func) {
        return false;
    }
    
    uint8_t code[16];
    size_t code_size = read_mem_func(address, code, sizeof(code));
    
    if (code_size == 0) {
        return false;
    }
    
    cs_insn *insn;
    size_t count = cs_disasm(cs_handle, code, code_size, address, 1, &insn);
    
    bool is_call = false;
    if (count > 0) {
        is_call = (insn[0].id == X86_INS_CALL);
        cs_free(insn, count);
    }
    
    return is_call;
}

size_t disasm_instruction_length(size_t address, size_t (*read_mem_func)(size_t, uint8_t*, size_t)) {
    if (!cs_initialized || !read_mem_func) {
        return 0;
    }
    
    uint8_t code[16];
    size_t code_size = read_mem_func(address, code, sizeof(code));
    
    if (code_size == 0) {
        return 0;
    }
    
    cs_insn *insn;
    size_t count = cs_disasm(cs_handle, code, code_size, address, 1, &insn);
    
    size_t length = 0;
    if (count > 0) {
        length = insn[0].size;
        cs_free(insn, count);
    }
    
    return length;
}

bool disasm_has_ret_in_range(size_t start_addr, size_t end_addr, size_t (*read_mem_func)(size_t, uint8_t*, size_t)) {
    if (!cs_initialized || !read_mem_func) {
        return false;
    }
    
    size_t range_size = end_addr - start_addr;
    if (range_size > 256) {
        range_size = 256;
    }
    
    uint8_t code[256];
    size_t code_size = read_mem_func(start_addr, code, range_size);
    
    if (code_size == 0) {
        return false;
    }
    
    cs_insn *insn;
    size_t count = cs_disasm(cs_handle, code, code_size, start_addr, 0, &insn);
    
    bool found_ret = false;
    for (size_t i = 0; i < count; i++) {
        if (insn[i].id == X86_INS_RET) {
            found_ret = true;
            break;
        }
    }
    
    if (count > 0) {
        cs_free(insn, count);
    }
    
    return found_ret;
}

size_t disasm_find_call(size_t start_addr, size_t search_range, size_t (*read_mem_func)(size_t, uint8_t*, size_t)) {
    if (!cs_initialized || !read_mem_func) {
        return 0;
    }
    
    if (search_range > 256) {
        search_range = 256;
    }
    
    uint8_t code[256];
    size_t code_size = read_mem_func(start_addr, code, search_range);
    
    if (code_size == 0) {
        return 0;
    }
    
    cs_insn *insn;
    size_t count = cs_disasm(cs_handle, code, code_size, start_addr, 0, &insn);
    
    size_t call_addr = 0;
    for (size_t i = 0; i < count; i++) {
        if (insn[i].id == X86_INS_CALL) {
            call_addr = insn[i].address;
            break;
        }
    }
    
    if (count > 0) {
        cs_free(insn, count);
    }
    
    return call_addr;
}

void disasm_print(size_t address, 
                  int count, 
                  size_t current_rip,
                  size_t (*read_mem_func)(size_t, uint8_t*, size_t),
                  source_location_t* (*get_source_line)(uint64_t address)) {
    if (!cs_initialized || !read_mem_func) {
        printf("Disassembler not initialized\n");
        return;
    }
    
    printf("Disassembly at 0x%lx:\n\n", address);
    
    // Read code
    uint8_t code[1024];
    size_t code_size = read_mem_func(address, code, sizeof(code));
    
    if (code_size == 0) {
        printf("Failed to read memory at 0x%lx\n", address);
        return;
    }
    
    // Disassemble
    cs_insn *insn;
    size_t insn_count = cs_disasm(cs_handle, code, code_size, address, count, &insn);
    
    if (insn_count > 0) {
        for (size_t i = 0; i < insn_count; i++) {
            // Show address and bytes
            printf("0x%016lx:  ", insn[i].address);
            
            for (size_t j = 0; j < insn[i].size; j++) {
                printf("%02x ", insn[i].bytes[j]);
            }
            
            // Padding for alignment
            for (size_t j = insn[i].size; j < 8; j++) {
                printf("   ");
            }
            
            // Show mnemonic and operands
            printf("  %-8s", insn[i].mnemonic);
            if (strlen(insn[i].op_str) > 0) {
                printf(" %-30s", insn[i].op_str);
            }
            else {
                printf(" %-30s", "");
            }
            
            // Add source line info if callback provided
            if (get_source_line) {
                source_location_t *loc = get_source_line(insn[i].address);
                if (loc && loc->file) {
                    const char *filename = strrchr(loc->file, '/');
                    if (filename) {
                        filename++;
                    } else {
                        filename = loc->file;
                    }
                    printf(" ; %s:%lu", filename, loc->line);
                }
            }

            // Highlight current RIP
            if (current_rip > 0 && insn[i].address == current_rip) {
                printf("  <-- RIP");
            }
            
            printf("\n");
        }
        
        cs_free(insn, insn_count);
    } else {
        printf("Failed to disassemble at 0x%lx\n", address);
    }
    
    printf("\n");
}

void free_source_location_wrapper(source_location_t *loc) {
    if (!loc) return;
    free(loc->file);
    free(loc);
}