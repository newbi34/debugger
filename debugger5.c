#define _GNU_SOURCE

#include "dwarf_context.h"
#include "disasm.h"

#include <sys/wait.h>
#include <sys/types.h>
#include <unistd.h>
#include <stdio.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stddef.h>
#include <stdbool.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define REG_SIZE 8
#define MAX_TOKENS 8
#define MAX_LENGTH 32
#define MAX_ENTRIES 256

// ----------------------------------------
// globals
// ----------------------------------------

typedef void* (*action_fn)(const char**);
struct action_entry 
{
    const char* name;
    action_fn func;
    const char* help;
};
const struct action_entry actions[];

pid_t pid;
u_int8_t bp_high_index;

size_t base_address;
const char* binary_path;

dwarf_context_t* d_ctx;

// ----------------------------------------
// base address for position independant executables
// ----------------------------------------

size_t get_base_address(pid_t pid) 
{
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);

    FILE *maps = fopen(path, "r");
    if (!maps) return 0;

    char line[256];
    size_t base = 0;
    while (fgets(line, sizeof(line), maps)) 
    {
        unsigned long start, end;
        char perms[5], dev[6], mapname[256];
        unsigned long offset, inode;
        int fields = sscanf(line, "%lx-%lx %4s %lx %5s %lu %s", &start, &end, perms, &offset, dev, &inode, mapname);
        if (fields >= 6 && strstr(line, "r--p") && strstr(line, binary_path)) // dwarf wants address of first segment, not the executable one 
        {
            base = start;
            break;
        }
    }
    fclose(maps);
    printf("base: 0x%lx\n\n", base);
    return base;
}

// ----------------------------------------
// register related functions
// ----------------------------------------

typedef enum
{
    r15,
    r14,
    r13,
    r12,
    rbp,
    rbx,
    r11,
    r10,
    r9,
    r8,
    rax,
    rcx,
    rdx,
    rsi,
    rdi,
    orig_rax,
    rip,
    cs,
    eflags,
    rsp,
    ss,
    fs_base,
    gs_base,
    ds,
    es,
    fs,
    gs
} reg;

typedef struct user_regs_struct user_regs;

typedef struct 
{
    const char *name;   // alias
    reg offset;         // offset inside user_regs
} reg_entry_t;

const reg_entry_t reg_table[] = 
{
    { "rip", rip },
    { "rax", rax },
    { "rbx", rbx },
    { "rcx", rcx },
    { "rdx", rdx },
    { "rsi", rsi },
    { "rdi", rdi },
    { "rbp", rbp },
    { "rsp", rsp },
    { "r8",  r8 },      
    { "r9",  r9 },   
    { "r10", r10 },
    { "r11", r11 },
    { "r12", r12 },
    { "r13", r13 },
    { "r14", r14 },
    { "r15", r15 },
    { "orig_rax", orig_rax },

    { "rsp", rsp }, 
    { "rbp", rbp },    

    { "cs", cs },
    { "eflags", eflags }, 
    { "ss", ss },
    { "fs_base", fs_base },
    { "gs_base", gs_base },
    { "ds", ds },
    { "es", es },
    { "fs", fs },
    { "gs", gs },    

    { NULL, 0 }
};

void print_regs(const user_regs* regs)
{
    printf("rip = 0x%llx\n", regs->rip);     
    printf("rax = 0x%llx\n", regs->rax);   
    printf("rbx = 0x%llx\n", regs->rbx);      
    printf("rcx = 0x%llx\n", regs->rcx);         
    printf("rdx = 0x%llx\n", regs->rdx); 
    printf("rsi = 0x%llx\n", regs->rsi);           
    printf("rdi = 0x%llx\n", regs->rdi);           
    printf("r8 = 0x%llx\n", regs->r8);    
    printf("r9 = 0x%llx\n", regs->r9);   
    printf("r10 = 0x%llx\n", regs->r10); 
    printf("r11 = 0x%llx\n", regs->r11); 
    printf("r12 = 0x%llx\n", regs->r12);
    printf("r13 = 0x%llx\n", regs->r13);
    printf("r14 = 0x%llx\n", regs->r14);
    printf("r15 = 0x%llx\n", regs->r15);
    printf("orig_rax = 0x%llx\n", regs->orig_rax);
    printf("rsp = 0x%llx\n", regs->rsp);
    printf("rbp = 0x%llx\n", regs->rbp);
    printf("cs = 0x%llx\n", regs->cs);
    printf("eflags = 0x%llx\n", regs->eflags);
    printf("ss = 0x%llx\n", regs->ss);
    printf("fs_base = 0x%llx\n", regs->fs_base);
    printf("gs_base = 0x%llx\n", regs->gs_base);
    printf("ds = 0x%llx\n", regs->ds);
    printf("es = 0x%llx\n", regs->es);
    printf("fs = 0x%llx\n", regs->fs);
    printf("gs = 0x%llx\n", regs->gs);
}

const reg_entry_t* find_reg(const char* name)
{
    for (int i = 0; reg_table[i].name != NULL; i++)
    {
        if (!strcmp(name, reg_table[i].name)) return &reg_table[i];
    }
    return NULL;
}

size_t get_reg(const char* name)
{
    user_regs regs;
    ptrace(PTRACE_GETREGS, pid, NULL, &regs);

    const reg_entry_t* reg_entry = find_reg(name);
    size_t value;

    if (reg_entry == NULL)
    {
        printf("invalid register.\n\n");
        errno = 1;
        return 1;
    } 
    else
    {
        void* address = (void*)&regs;
        address += (reg_entry->offset * 8);
        memcpy(&value, (void*)address, REG_SIZE);
    }
    return value;
}

size_t set_reg(const char* name, size_t value)
{
    user_regs regs;
    ptrace(PTRACE_GETREGS, pid, NULL, &regs);

    const reg_entry_t* reg_entry = find_reg(name);
    if (reg_entry->name == NULL)
    {
        printf("invalid register.\n\n");
        return 1;
    } 
    else
    {
        void* address = (void*)&regs;
        address += (reg_entry->offset * 8);
        memcpy((void*)address, &value, REG_SIZE);
    
        ptrace(PTRACE_SETREGS, pid, NULL, &regs);
    }
    return 0;
}

// ----------------------------------------
// memory related functions
// ----------------------------------------

size_t get_mem(size_t address, size_t size, size_t* ptr)
{
    for (size_t i = 0; i < size; i++)
    {
        errno = 0;
        size_t data = ptrace(PTRACE_PEEKDATA, pid, address + (i * sizeof(size_t)), NULL);
        if (data == -1 && errno != 0) 
        {
            perror("ptrace(PEEKDATA)");
            return 1;
        }
        ptr[i] = data;
    }
    return 0;
}

size_t set_mem(size_t address, size_t size, size_t* ptr)
{
    for (size_t i = 0; i < size; i++)
    {
        errno = 0;
        if (ptrace(PTRACE_POKEDATA, pid, address + (i * sizeof(size_t)), ptr[i]) == -1) 
        {
            perror("ptrace(POKEDATA)");
            return 1;
        }
    }
    return 0;
}

// ----------------------------------------
// disasm helpers 
// ----------------------------------------

size_t read_code_for_disasm(size_t address, uint8_t *buffer, size_t max_size) 
{
    size_t bytes_read = 0;
    
    for (size_t i = 0; i < (max_size + 7) / 8; i++) 
    {
        size_t word;
        if (get_mem(address + i * 8, 1, &word) != 0) break;
        
        size_t to_copy = 8;
        if (bytes_read + 8 > max_size) to_copy = max_size - bytes_read;
        
        memcpy(buffer + bytes_read, &word, to_copy);
        bytes_read += to_copy;
    }
    
    return bytes_read;
}

source_location_t* get_source_for_disasm(uint64_t address) 
{
    dwarf_source_location_t* dwarf_loc = dwarf_address_to_line(d_ctx, address - base_address);
    
    if (!dwarf_loc) return NULL;
    
    source_location_t *loc = malloc(sizeof(source_location_t));
    loc->file = strdup(dwarf_loc->file);
    loc->line = dwarf_loc->line;
    
    dwarf_free_source_location(dwarf_loc);
    
    return loc;
}

// ----------------------------------------
// breakpoint related structs and functions
// ----------------------------------------

typedef struct
{
    size_t address;
    u_int8_t orig_byte;
    bool enabled;   
    bool conditional;   //TODO (need locals)
} breakpoint_t;

breakpoint_t bp_table[MAX_ENTRIES];

void disable_bp(size_t address)
{
    for (size_t i = 0; i < bp_high_index; i++)
    {
        if (bp_table[i].address != 0 && bp_table[i].address == address && bp_table[i].enabled == true)
        {
            size_t address = bp_table[i].address;

            size_t aligned = address & ~0x7;
            size_t word = ptrace(PTRACE_PEEKDATA, pid, aligned, NULL);

            size_t offset = address - aligned;
            u_int8_t* byte_ptr = (u_int8_t*)&word;
            byte_ptr[offset] = bp_table[i].orig_byte;
            
            ptrace(PTRACE_POKEDATA, pid, aligned, word);
            bp_table[i].enabled = false;
            break;
        }
    }
    return;
}

void enable_bp(size_t address)
{
    for (size_t i = 0; i < bp_high_index; i++)
    {
        if (bp_table[i].address == address && bp_table[i].enabled == false)
        {
            size_t address = bp_table[i].address;

            size_t aligned = address & ~0x7;
            size_t word = ptrace(PTRACE_PEEKDATA, pid, aligned, NULL);

            size_t offset = address - aligned;
            u_int8_t* byte_ptr = (u_int8_t*)&word;
            byte_ptr[offset] = 0xCC;
            
            ptrace(PTRACE_POKEDATA, pid, aligned, word);
            bp_table[i].enabled = true;
            break;
        }
    }
    return;
}

size_t remove_breakpoint(size_t address)
{
    for (size_t i = 0; i < bp_high_index; i++)
    {
        if (bp_table[i].address == address)
        {
            disable_bp(address);
            bp_table[i].address = 0;
            bp_table[i].orig_byte = 0;
            bp_table[i].enabled = 0;

            if (i == bp_high_index - 1) bp_high_index--;
            break;
        }
    }
    return 0;
}

size_t set_breakpoint(size_t address)
{
    for (size_t i = 0; i < bp_high_index; i++)
    {
        if (address == bp_table[i].address)
        {
            printf("breakpoint already exists for that location.\n");
            return 1;
        }
    }
    
    int index = 0;
    while (bp_table[index].address != 0 && index < 256) index++;
    if (index == bp_high_index) bp_high_index++;

    if (bp_high_index == MAX_ENTRIES)
    {
        printf("breakpoint table full.\n");
        return 1;
    }

    size_t aligned = address & ~0x7;
    size_t word = ptrace(PTRACE_PEEKDATA, pid, aligned, NULL);

    size_t offset = address - aligned;
    u_int8_t* byte_ptr = (u_int8_t*)&word;
    u_int8_t orig_byte = byte_ptr[offset];  

    bp_table[index].address = address;
    bp_table[index].orig_byte = orig_byte;
    bp_table[index].enabled = true;

    byte_ptr[offset] = 0xCC;
    if (ptrace(PTRACE_POKEDATA, pid, aligned, word) == -1)
    {
        printf("address - 0x%lx  ", address);
        perror("ptrace(PTRACE_POKEDATA)");
        remove_breakpoint(address);
    }
    return 0;
}

breakpoint_t* find_breakpoint(size_t address)
{
    for (size_t i = 0; i < bp_high_index; i++)
    {
        if (bp_table[i].address == address)
        {
            return &bp_table[i];
        }
    }
    return NULL;
}

// ----------------------------------------
// "instruction specific funstions
// ----------------------------------------

bool is_call_instruction(size_t address)
{
    size_t aligned = address & ~0x7;
    size_t word = ptrace(PTRACE_PEEKDATA, pid, aligned, NULL);
    
    size_t offset = address - aligned;
    u_int8_t* bytes = (u_int8_t*)&word;
    u_int8_t opcode = bytes[offset];
    
    // 0xE8 = near relative call
    // 0xFF = indirect call (need to check ModR/M byte)
    // 0x9A = far absolute call (rarely used)
    if (opcode == 0xE8 || opcode == 0x9A) {
        return true;
    }
    
    if (opcode == 0xFF) {
        // Need to read next byte if we're at the edge of the word
        u_int8_t modrm;
        if (offset + 1 < 8) {
            modrm = bytes[offset + 1];
        } else {
            // Need to read next word
            size_t next_word = ptrace(PTRACE_PEEKDATA, pid, aligned + 8, NULL);
            modrm = *(u_int8_t*)&next_word;
        }
        u_int8_t reg_bits = (modrm >> 3) & 0x7;
        return (reg_bits == 2 || reg_bits == 3);
    }
    
    return false;
}

size_t find_call_instruction(size_t start_addr, size_t max_bytes)
{
    for (size_t i = 0; i < max_bytes; i++) {
        if (is_call_instruction(start_addr + i)) {
            return start_addr + i;
        }
    }
    return 0; 
}

size_t get_call_instruction_length(size_t address)
{
    size_t aligned = address & ~0x7;
    size_t word = ptrace(PTRACE_PEEKDATA, pid, aligned, NULL);
    
    size_t offset = address - aligned;
    u_int8_t* bytes = (u_int8_t*)&word;
    u_int8_t opcode = bytes[offset];
    
    if (opcode == 0xE8) return 5;  // E8 + 4 bytes for 32-bit relative offset
    
    if (opcode == 0xFF) 
    {
        // This is more complex - indirect calls have variable length
        // For simplicity, we'll estimate common cases
        u_int8_t modrm = bytes[offset + 1];
        u_int8_t mod = (modrm >> 6) & 0x3;
        
        if (mod == 3)return 2;  // FF /2 or FF /3 - register indirect
        else if (mod == 0)return 2;  // Simple indirect
        else if (mod == 1)return 3;  // With 8-bit displacement
        else return 6;  // With 32-bit displacement
    }
    
    if (opcode == 0x9A) return 7;  // Far call with segment:offset
    
    printf("call_instruction_length error. exitting\n");
    exit(1);
}

// ----------------------------------------
// "user command -> action" functions and user interaction
// ----------------------------------------

int handle_signal(bool print)
{
    int status;
    waitpid(pid, &status, 0);

    if (WIFEXITED(status))
    {
        printf("debuggee exited with exit code: %d\n\n", WEXITSTATUS(status));
        exit(0); 
    }
    
    if (WIFSTOPPED(status) && print)
    {
        switch(WSTOPSIG(status))
        {
            case SIGTRAP:
                printf("debuggee stopped by SIGTRAP\n");
                break;
            case SIGWINCH:
                printf("changed terminal size... no action taken\n");
                break;
            case SIGKILL:
                printf("debuggee killed by SIGKILL\n");
                exit(0);
                break;
            case SIGSEGV:
                printf("debuggee stopped by SIGSEGV (segmentation fault)\n");
                break;
            case SIGILL:
                printf("illegal instruction\n");
                break;
            default:
                printf("debuggee stopped by signal %d\n", WSTOPSIG(status));
                break;
        }
    }
    return WSTOPSIG(status);
}

void* wrap_help(const char** argv)
{
    int i = 0;
    while (actions[i].name != NULL)
    {
        printf("%s %s\n", actions[i].name, actions[i].help);
        i++;
    }
    return (void*)0;
}

void* wrap_ss(const char** argv)
{
    size_t rip = get_reg("rip");
    breakpoint_t* bp = find_breakpoint(rip);

    if (bp != NULL && bp->enabled)
    {
        disable_bp(rip);
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
        handle_signal(true);
        enable_bp(rip);
    }
    else
    {
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
        handle_signal(true);
    }

    rip = get_reg("rip");
    bp = find_breakpoint(rip);

    dwarf_source_location_t* loc = dwarf_address_to_line(d_ctx, rip - base_address);
    const char *filename_only = strrchr(loc->file, '/');
    if (filename_only) filename_only++;
    else filename_only = loc->file;

    if (loc) 
    {
        printf("single stepped to 0x%lx (%s:%lu)\n", rip, filename_only, loc->line);
    }
    else
    {
        printf("single stepped to 0x%lx ... failed to fetch line information \n", rip);
    }

    if (bp != NULL && bp->enabled)
    {
        if (loc) 
        {
            printf("hit breakpoint at 0x%lx (%s:%ld)\n", rip, filename_only, loc->line);
        }
        else
        {
            printf("hit breakpoint at 0x%lx ... failed to fetch line information \n", rip);
        }
    }
    if(loc) dwarf_free_source_location(loc);

    return (void*)0;
}

void* wrap_cont(const char** argv)
{   
    size_t rip = get_reg("rip");
    breakpoint_t* bp = find_breakpoint(rip);
    
    if (bp != NULL && bp->enabled)
    {
        disable_bp(rip);
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
        handle_signal(false);
        enable_bp(rip);
    }

    ptrace(PTRACE_CONT, pid, NULL, NULL);
    int signal = handle_signal(true);

    rip = get_reg("rip");
    if (signal == SIGTRAP)
    {
        rip = rip - 1;
        set_reg("rip", rip);
    }

    bp = find_breakpoint(rip);

    dwarf_source_location_t* loc = dwarf_address_to_line(d_ctx, rip - base_address);
    const char *filename_only = strrchr(loc->file, '/');
    if (filename_only) filename_only++;
    else filename_only = loc->file;
    if (loc) 
    {
        printf("continued to 0x%lx (%s:%lu)\n", rip, filename_only, loc->line);
    }
    else
    {
        printf("continued to 0x%lx ... failed to fetch line information \n", rip);
    }

    if (bp != NULL && bp->enabled)
    {
        if (loc) 
        {
            printf("hit breakpoint at 0x%lx (%s:%ld)\n\n", rip, filename_only, loc->line);
        }
        else
        {
            printf("hit breakpoint at 0x%lx ... failed to fetch line information \n\n", rip);
        }
    }
    if(loc) dwarf_free_source_location(loc);

    return (void*)0;
}

void* wrap_get_reg(const char** argv) 
{
    user_regs regs;
    printf("reading register: %s\n", argv[1]);

    size_t value;
    if (!strcmp(argv[1], "all"))
    {
        ptrace(PTRACE_GETREGS, pid, NULL, &regs);
        print_regs(&regs);
    }
    else
    {
        value = get_reg(argv[1]);
        if (errno == 1) return (void*)0;
        printf("value: 0x%lx\n\n", value);
    }

    return (void*)0;
}

void* wrap_set_reg(const char** argv) 
{
    printf("writing to register: %s - %s\n\n", argv[1], argv[2]);

    size_t value = strtoull(argv[2], NULL, 0);

    set_reg(argv[1], value);

    return (void*)0;
}

void* wrap_get_mem(const char** argv) 
{
    size_t address = strtoull(argv[1], NULL, 0);
    size_t size = strtoull(argv[2], NULL, 0);
    size_t* ptr = calloc(size, sizeof(size_t));

    printf("reading memory: <-- lsb  msb -->\n");

    if (get_mem(address, size, ptr))
    {
        printf("read aborted.\n");
        return(void*)0;
    }

    size *= sizeof(size_t); // bytes
    unsigned char *bytes = (unsigned char*)ptr;
    for (size_t i = 0; i < size; i++) 
    {
        if (i % sizeof(size_t) == 0) printf("0x%lx: ", address + i);
        printf("%02x ", bytes[i]);
        if ((i + 1) % sizeof(size_t) == 0) printf("\n");
    }

    printf("\n");
    free(ptr);
    return (void*)0;
}

void* wrap_set_mem(const char** argv) 
{
    size_t address = strtoull(argv[1], NULL, 0);
    size_t size = strtoull(argv[2], NULL, 0);
    size_t* ptr = calloc(size, sizeof(size_t));

    for (size_t i = 0; i < size; i++)
    {
        ptr[i] = strtoull(argv[i + 3], NULL, 0);
    }

    printf("writing to memory:\n");

    if (set_mem(address, size, ptr))
    {
        printf("write aborted.\n");
        return(void*)0;
    }

    for (size_t i = 0; i < size; i++) printf("0x%lx: 0x%lx\n", address + i * sizeof(size_t), ptr[i]);

    printf("\n");
    free(ptr);
    return (void*)0;
}

void* wrap_set_bp(const char** argv) 
{
    size_t address = strtol(argv[1], NULL, 0);
    printf("set breakpoint at: 0x%lx\n\n", address);
    set_breakpoint(address);
    return (void*)0;
}

void* wrap_show_bps(const char** argv)
{
    for (size_t i = 0; i < bp_high_index; i++)
    {
        if (bp_table[i].address == 0) continue;
        dwarf_source_location_t* loc = dwarf_address_to_line(d_ctx, bp_table[i].address - base_address);
        const char *filename_only = strrchr(loc->file, '/');
        if (filename_only) filename_only++;
        else filename_only = loc->file;

        printf("breakpoint %ld at 0x%lx (%s:%ld): %s\n", i, bp_table[i].address, filename_only, loc->line, bp_table[i].enabled ? "enabled" : "disabled");
        dwarf_free_source_location(loc);
    }
    printf("\n");
    return (void*)0;
}

void* wrap_set_source_line_bp(const char** argv)
{
    size_t line = strtol(argv[2], NULL, 0);
    size_t address = dwarf_line_to_address(d_ctx, argv[1], line); // any file, works for 1 file only

    if (address == 0) 
    {
        printf("address not found for line %ld\n\n", line);
        return (void*)1;
    }

    set_breakpoint(address + base_address);
    printf("set breakpoint at: 0x%lx\n\n", address + base_address);
    return (void*)0;
}

void* wrap_get_source_line(const char** argv)
{
    size_t address = strtol(argv[1], NULL, 0);
    address = address - base_address;
    dwarf_source_location_t* loc = dwarf_address_to_line(d_ctx, address);

    if (loc == NULL) {
        printf("No source line found for address 0x%lx\n\n", address + base_address);
        return (void*)1;
    }
    
    const char *filename_only = strrchr(loc->file, '/');
    if (filename_only) filename_only++;
    else filename_only = loc->file;

    printf("address: 0x%lx -> %s:%ld, column: %ld\n\n", loc->address + base_address, filename_only, loc->line, loc->column);
    dwarf_free_source_location(loc);
    return (void*)0;
}

void* wrap_step_into(const char** argv) // todo
{
    /*  if on breakpoint: disable it, on_bp = true
        get current line
        find function name we are currently in

        get next line
        find function name we are currently in
        
        get search range
        if names differ || next_line == 0:
            search range = 1000

        find ret instruction
        if found:
            bp ret_addr
            cont
            handle signal 
            ss
            handle signal           
            goto print

        find call instruction
        if found:
            bp call_addr
            cont
            handle signal
            ss
            handle signal
            goto print
        else
            bp next_source
            cont
            handle signal
            ss
            handle signal

        get rip, filename
        print: print result
        if on_bp: reset it
    */

    size_t orig_rip = get_reg("rip");
    breakpoint_t* bp = find_breakpoint(rip);
    bool disabled_bp = false;
    if (bp != NULL && bp->enabled) 
    {
        disable_bp(orig_rip);
        disabled_bp = true;
    }

    dwarf_source_location_t* current_loc = dwarf_address_to_line(d_ctx, orig_rip - base_address);
    if (!current_loc) 
    {
        printf("cannot get current location? likely cause is we are not executing any source file code and are in dlls.\n");
        return (void*)1;
    }

    const char *filename_only = strrchr(current_loc->file, '/');
    if (filename_only) filename_only++;
    else filename_only = current_loc->file;

    size_t next_line_addr;
    size_t initial = current_loc->line;
    while ((next_line_addr = dwarf_line_to_address(d_ctx, filename_only, current_loc->line + 1)) == 0) 
    {
        current_loc->line += 1; // if a line is empty in between, go to next line
        if (current_loc->line - initial > 10) // last line
        {
            goto ret;            
        }
    }

    ret:
    size_t search_range;




    if (disabled_bp) enable_bp(orig_rip);
    return (void*)0;
}


/*void* wrap_step_into(const char** argv) // todo
{
    size_t rip = get_reg("rip");
    breakpoint_t* bp = find_breakpoint(rip);
    bool disabled_bp = false;
    if (bp != NULL && bp->enabled) // disable bp to check if we are at a jump
    {
        disable_bp(rip);
        disabled_bp = true;
    }
    
    // Check if we're at a RET instruction (0xC3 or 0xC2)

    dwarf_source_location_t* current_loc = dwarf_address_to_line(d_ctx, rip - base_address);
    if (!current_loc) 
    {
        printf("cannot get current location? likely cause is we are not executing any source file code and are in dlls.\n");
        return (void*)1;
    }

    const char *filename_only = strrchr(current_loc->file, '/');
    if (filename_only) filename_only++;
    else filename_only = current_loc->file;

    size_t next_line_addr;
    size_t initial = current_loc->line;
    while ((next_line_addr = dwarf_line_to_address(d_ctx, filename_only, current_loc->line + 1)) == 0) 
    {
        current_loc->line += 1; // if a line is empty in between, go to next line
        if (current_loc->line - initial > 1000) // last line
        {
            printf("single stepping on line %ld\n", current_loc->line);
            ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
            handle_signal(false); // should exit
            break;
        }
    }
    dwarf_free_source_location(current_loc);

    size_t call_addr = find_call_instruction(rip, next_line_addr + base_address - rip);


    printf("call - 0x%lx... next line - %ld\n", call_addr, next_line_addr);

    if (disabled_bp)
    {
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
        handle_signal(false);
        enable_bp(rip);
        rip = get_reg("rip");  // Get new RIP
    
        // Check if we stepped past the CALL
        if (call_addr > 0 && rip > call_addr) goto print;// if we executed the jump already, skip all move logic and only print results
    }

    if (call_addr)
    {
        breakpoint_t* existing_bp = find_breakpoint(call_addr);
        bool setp_bp = (existing_bp == NULL);
        set_breakpoint(call_addr);

        ptrace(PTRACE_CONT, pid, NULL, NULL);
        handle_signal(false);

        rip = get_reg("rip");
        set_reg("rip", rip - 1); // revert rip by 1 byte after executing 0XCC

        if (setp_bp) remove_breakpoint(call_addr);

        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
        handle_signal(false);

        rip = get_reg("rip");
    }
    else
    {
        breakpoint_t* existing_bp = find_breakpoint(call_addr);
        bool setp_bp = (existing_bp == NULL);

        set_breakpoint(next_line_addr + base_address);

        ptrace(PTRACE_CONT, pid, NULL, NULL);
        handle_signal(true);

        rip = get_reg("rip");

        if (setp_bp) remove_breakpoint(next_line_addr + base_address);

        set_reg("rip", next_line_addr + base_address); // revert rip by 1 byte after executing 0XCC
        rip = next_line_addr + base_address;
    }
    
    print:
    bp = find_breakpoint(rip);

    dwarf_source_location_t* loc = dwarf_address_to_line(d_ctx, rip - base_address);
    const char *filename_only1 = strrchr(loc->file, '/');
    if (filename_only1) filename_only1++;
    else filename_only1 = loc->file;
    if (loc) 
    {
        printf("stepped to 0x%lx (%s:%lu)\n", rip, filename_only1, loc->line);
    }
    else
    {
        printf("stepped to 0x%lx ... failed to fetch line information \n", rip);
    }

    if (bp != NULL && bp->enabled)
    {
        if (loc) 
        {
            
            printf("hit breakpoint at 0x%lx (%s:%ld)\n\n", rip, filename_only1, loc->line);
        }
        else
        {
            printf("hit breakpoint at 0x%lx ... failed to fetch line information \n\n", rip);
        }
    }
    if(loc) dwarf_free_source_location(loc);
    
    return (void*)0;
}*/

void* wrap_step_over(const char** argv) 
{
    size_t rip = get_reg("rip");
    breakpoint_t* bp = find_breakpoint(rip);
    bool disabled_bp = false;
    if (bp != NULL && bp->enabled)
    {
        disable_bp(rip);
        disabled_bp = true;
    }
    
    dwarf_source_location_t* current_loc = dwarf_address_to_line(d_ctx, rip - base_address);
    if (!current_loc) 
    {
        printf("cannot get current location. likely cause is we are not executing any source file code and are in dlls.\n");
        return (void*)1;
    }
    
    const char *filename_only = strrchr(current_loc->file, '/');
    if (filename_only) filename_only++;
    else filename_only = current_loc->file;

    size_t next_line_addr;
    size_t initial = current_loc->line;
    while ((next_line_addr = dwarf_line_to_address(d_ctx, filename_only, current_loc->line + 1)) == 0) 
    {
        current_loc->line += 1; // if a line is empty in between, go to next line
        if (current_loc->line - initial > 1000) goto end;// last line
    }
    dwarf_free_source_location(current_loc);

    if (disabled_bp)
    {
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
        handle_signal(false);
        enable_bp(rip);
    }
    set_breakpoint(next_line_addr + base_address);
    
    end:
    ptrace(PTRACE_CONT, pid, NULL, NULL);
    handle_signal(true);
    
    remove_breakpoint(next_line_addr + base_address);
    
    set_reg("rip", next_line_addr + base_address);
    
    rip = next_line_addr + base_address;
    bp = find_breakpoint(rip);

    dwarf_source_location_t* loc = dwarf_address_to_line(d_ctx, rip - base_address);
    const char *filename_only1 = strrchr(loc->file, '/');
    if (filename_only1) filename_only1++;
    else filename_only1 = loc->file;
    if (loc) 
    {
        printf("stepped to 0x%lx (%s:%lu)\n", rip, filename_only1, loc->line);
    }
    else
    {
        printf("stepped to 0x%lx ... failed to fetch line information \n", rip);
    }

    if (bp != NULL && bp->enabled)
    {
        if (loc) 
        {
            
            printf("hit breakpoint at 0x%lx (%s:%ld)\n\n", rip, filename_only1, loc->line);
        }
        else
        {
            printf("hit breakpoint at 0x%lx ... failed to fetch line information \n\n", rip);
        }
    }
    if(loc) dwarf_free_source_location(loc);
    
    return (void*)0;
}

void* wrap_disasm(const char** argv) 
{
    size_t address;
    int num_instructions = 10;
    
    if (argv[1] == NULL || argv[1][0] == '\0') address = get_reg("rip");
    else address = strtoull(argv[1], NULL, 0);
    
    if (argv[2] != NULL || argv[2][0] != '\0') num_instructions = atoi(argv[2]);
    
    disasm_print(address, num_instructions, get_reg("rip"), read_code_for_disasm, get_source_for_disasm);
    
    return (void*)0;
}

const struct action_entry actions[] =
{
    { "help", wrap_help, "- prints help."},
    { "ss", wrap_ss, "- executes a single cpu instruction."},
    { "cont", wrap_cont, "- continues execution." },
    { "getreg", wrap_get_reg, "<reg> - get the contents of a register specified by <reg>." },
    { "setreg", wrap_set_reg, "<reg> <value> - set the contents of a register specified by <reg> to the value of <value>." },
    { "getmem", wrap_get_mem, "<address> <size> - get the content of a memory location at <address>, extending for <size> words." },
    { "setmem", wrap_set_mem, "<address> <size> <value0> ... <valueN>- set the content of a memory location at <address> to  <value0>, extending for <size> words with <valueN>." },
    { "setbp", wrap_set_bp, "<address> - set a breakpoint at the <address>." },
    { "showbps", wrap_show_bps, "- shows all breakpoints"},
    { "setsbp", wrap_set_source_line_bp, "<file name> <line> - sets a breakpoint at the <line>"},
    { "sline", wrap_get_source_line, "<address> - gives you the source line corresponding to the <address>"},
    { "stepinto", wrap_step_into, "- if we are at a function, step into the function"},
    { "stepover", wrap_step_over, "- if we are at a function, execute the whole function"},
    { "disasm", wrap_disasm, "<address> <number of instructions> - dissasembles the code at <address> for <number of instructions>"},

    { NULL, NULL, NULL }
};

action_fn find_action(const char* name) 
{
    int i = 0;
    while (actions[i].name != NULL)
    {
        if (!strcmp(actions[i].name, name)) return actions[i].func;
        i++;
    }
    return NULL;
}

// ----------------------------------------
// initialisation, setup and main loop 
// ----------------------------------------

void repl()
{
    char line[256];

    char** argv = calloc(MAX_TOKENS, sizeof(char*));
    for (int i = 0; i < MAX_TOKENS; i++)
    {
        argv[i] = calloc(MAX_LENGTH, sizeof(char));
    }
    while (1) 
    {
        for (int i = 0; i < MAX_TOKENS; i++) argv[i][0] = '\0';
        
        fgets(line, sizeof(line), stdin);
        char* token = strtok(line, " \n\t");
        size_t i = 0;
        while (token != NULL) 
        {
            strcpy(argv[i++], token);
            token = strtok(NULL, " \n\t");
        }

        action_fn action = find_action(argv[0]);
        if (action == NULL) 
        {
            printf("invalid command.\n\n");
        }
        else
        {
            const char** argv_c = (const char **)argv;
            action(argv_c);
        }
    }
}

int main(int argc, char** argv)
{
    binary_path = argv[1];

    d_ctx = dwarf_context_init(binary_path);
    int code = disasm_init();

    if (!d_ctx || code)
    {
        printf("initialisation error");
        return 1;
    }

    /*if (!strcmp(argv[1], "-a")) 
    {
        pid = atoi(argv[2]);
        ptrace(PTRACE_ATTACH, pid);
    }*/

    pid = fork();

    if (pid == 0)
    {
        ptrace(PTRACE_TRACEME);
        char name[256];
        snprintf(name, sizeof(name), "./%s", binary_path);
        execlp(name, name, NULL);
    }
    else
    {
        int status;
        waitpid(pid, &status, 0);
        printf("Child stopped by signal %d\n\n", WSTOPSIG(status));

        printf("%d\n", pid);
        base_address = get_base_address(pid);
    }

    repl();

    return 0;
}