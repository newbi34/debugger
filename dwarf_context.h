#ifndef DWARF_CONTEXT_H
#define DWARF_CONTEXT_H

#include <libdwarf/libdwarf.h>
#include <libdwarf/dwarf.h>
#include <stdint.h>
#include <stdbool.h>

/* Represents a source location with file, line, and column */
typedef struct {
    char *file;           /* Source file path */
    uint64_t line;        /* Line number */
    uint64_t column;      /* Column number */
    uint64_t address;     /* Machine address */
} dwarf_source_location_t;

/* Represents a variable with its properties */
typedef struct {
    char *name;           /* Variable name */
    char *type_name;      /* Human-readable type (e.g., "int", "struct foo*") */
    uint64_t address;     /* Memory address or offset */
    uint64_t size;        /* Size in bytes */
    bool is_pointer;      /* Whether this is a pointer type */
    bool is_array;        /* Whether this is an array type */
    int array_length;     /* If array, its length (-1 if unknown) */
    Dwarf_Off type_offset;/* DWARF offset of the type DIE */
} dwarf_variable_info_t;

/* Global DWARF context - maintains all debugging information */
typedef struct {
    Dwarf_Debug dbg;      /* libdwarf handle */
    int fd;               /* File descriptor for the executable */
    char *executable_path;/* Path to the debugged program */
} dwarf_context_t;

/* Initialize the global DWARF context from an executable file */
dwarf_context_t* dwarf_context_init(const char *executable_path);

/* Clean up and free the DWARF context */
void dwarf_context_destroy(dwarf_context_t *ctx);

/* Convert a machine address to source location (line, file, column) */
dwarf_source_location_t* dwarf_address_to_line(dwarf_context_t *ctx, uint64_t address);

/* Convert a source location (file:line) to machine address */
uint64_t dwarf_line_to_address(dwarf_context_t *ctx, const char *file, uint64_t line);

/* Get all addresses that correspond to a source line (for setting breakpoints) */
uint64_t* dwarf_get_line_addresses(dwarf_context_t *ctx, const char *file, uint64_t line, int *count);

/* Find a variable by name in the current scope/function */
dwarf_variable_info_t* dwarf_find_variable(dwarf_context_t *ctx, const char *name, uint64_t pc);

/* Get all local variables in a function at a given address */
dwarf_variable_info_t** dwarf_get_local_variables(dwarf_context_t *ctx, uint64_t pc, int *count);

/* Free a source location structure */
void dwarf_free_source_location(dwarf_source_location_t *loc);

/* Free a variable info structure */
void dwarf_free_variable_info(dwarf_variable_info_t *var);

/* Free an array of variable info structures */
void dwarf_free_variable_array(dwarf_variable_info_t **vars, int count);

#endif