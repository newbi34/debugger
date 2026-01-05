#include "dwarf_context.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

// dies ----------------------------------------------------------------------------------------------------

/* Helper: Get a string attribute from a DIE */
static char* get_die_string(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Half attr) {
    Dwarf_Error err = 0;
    Dwarf_Attribute attr_val;
    char *str = NULL;
    
    if (dwarf_attr(die, attr, &attr_val, &err) == DW_DLV_OK) {
        char *temp = NULL;
        if (dwarf_formstring(attr_val, &temp, &err) == DW_DLV_OK) {
            str = strdup(temp);  /* Make a copy we can free later */
        }
        dwarf_dealloc(dbg, attr_val, DW_DLA_ATTR);
    }
    return str;
}

/* Helper: Get an unsigned number attribute from a DIE */
static bool get_die_udata(Dwarf_Debug dbg, Dwarf_Die die, Dwarf_Half attr, Dwarf_Unsigned *value) {
    Dwarf_Error err = 0;
    Dwarf_Attribute attr_val;
    bool success = false;
    
    if (dwarf_attr(die, attr, &attr_val, &err) == DW_DLV_OK) {
        if (dwarf_formudata(attr_val, value, &err) == DW_DLV_OK) {
            success = true;
        }
        dwarf_dealloc(dbg, attr_val, DW_DLA_ATTR);
    }
    return success;
}

/* Helper: Resolve a type DIE to get its name and properties */
static char* resolve_type_name(Dwarf_Debug dbg, Dwarf_Die type_die, bool *is_pointer, bool *is_array, int *array_len) {
    Dwarf_Error err = 0;
    Dwarf_Half tag;
    char *type_name = NULL;
    *is_pointer = false;
    *is_array = false;
    *array_len = -1;
    
    /* Follow the type chain (pointer -> typedef -> base type, etc) */
    Dwarf_Die current_die = type_die;
    char *base_name = NULL;
    int pointer_depth = 0;
    
    while (current_die) {
        if (dwarf_tag(current_die, &tag, &err) != DW_DLV_OK) {
            break;
        }
        
        /* Check what kind of type this is */
        if (tag == DW_TAG_pointer_type) {
            pointer_depth++;
            *is_pointer = true;
        } else if (tag == DW_TAG_array_type) {
            *is_array = true;
            /* Try to get array bounds */
            Dwarf_Die child;
            if (dwarf_child(current_die, &child, &err) == DW_DLV_OK) {
                Dwarf_Unsigned upper_bound;
                if (get_die_udata(dbg, child, DW_AT_upper_bound, &upper_bound)) {
                    *array_len = (int)upper_bound + 1;
                }
                dwarf_dealloc(dbg, child, DW_DLA_DIE);
            }
        } else if (tag == DW_TAG_base_type || tag == DW_TAG_structure_type || 
                   tag == DW_TAG_class_type || tag == DW_TAG_enumeration_type ||
                   tag == DW_TAG_union_type) {
            /* This is the actual base type - get its name */
            base_name = get_die_string(dbg, current_die, DW_AT_name);
            break;
        }
        
        /* Follow the type reference to the next level */
        Dwarf_Attribute type_attr;
        if (dwarf_attr(current_die, DW_AT_type, &type_attr, &err) != DW_DLV_OK) {
            break;
        }
        
        Dwarf_Off type_offset;
        if (dwarf_global_formref(type_attr, &type_offset, &err) != DW_DLV_OK) {
            dwarf_dealloc(dbg, type_attr, DW_DLA_ATTR);
            break;
        }
        dwarf_dealloc(dbg, type_attr, DW_DLA_ATTR);
        
        /* Get the DIE at this offset */
        Dwarf_Die next_die;
        if (dwarf_offdie(dbg, type_offset, &next_die, &err) != DW_DLV_OK) {
            break;
        }
        
        if (current_die != type_die) {
            dwarf_dealloc(dbg, current_die, DW_DLA_DIE);
        }
        current_die = next_die;
    }
    
    /* Build the final type name with pointer/array decorations */
    if (base_name) {
        size_t len = strlen(base_name) + pointer_depth + 10;
        if (*is_array) len += 20;
        
        type_name = malloc(len);
        strcpy(type_name, base_name);
        
        /* Add pointer stars */
        for (int i = 0; i < pointer_depth; i++) {
            strcat(type_name, "*");
        }
        
        /* Add array brackets */
        if (*is_array) {
            char buf[20];
            if (*array_len >= 0) {
                sprintf(buf, "[%d]", *array_len);
            } else {
                strcpy(buf, "[]");
            }
            strcat(type_name, buf);
        }
        
        free(base_name);
    } else {
        type_name = strdup("void");  /* Fallback for incomplete types */
    }
    
    if (current_die != type_die) {
        dwarf_dealloc(dbg, current_die, DW_DLA_DIE);
    }
    
    return type_name;
}

// context ----------------------------------------------------------------------------------------------------

/* Initialize DWARF context from executable */
dwarf_context_t* dwarf_context_init(const char *executable_path) {
    dwarf_context_t *ctx = malloc(sizeof(dwarf_context_t));
    if (!ctx) {
        fprintf(stderr, "Failed to allocate DWARF context\n");
        return NULL;
    }
    
    /* Open the executable file */
    ctx->fd = open(executable_path, O_RDONLY);
    if (ctx->fd < 0) {
        fprintf(stderr, "Failed to open executable '%s': %s\n", 
                executable_path, strerror(errno));
        free(ctx);
        return NULL;
    }
    
    /* Initialize libdwarf with this file */
    Dwarf_Error err = 0;
    if (dwarf_init(ctx->fd, DW_DLC_READ, NULL, NULL, &ctx->dbg, &err) != DW_DLV_OK) {
        fprintf(stderr, "Failed to initialise DWARF: %s\n", dwarf_errmsg(err));
        close(ctx->fd);
        free(ctx);
        return NULL;
    }
    
    ctx->executable_path = strdup(executable_path);
    
    printf("DWARF context initialised for '%s'\n", executable_path);
    return ctx;
}

/* Clean up DWARF context */
void dwarf_context_destroy(dwarf_context_t *ctx) {
    if (!ctx) return;
    
    if (ctx->dbg) {
        dwarf_finish(ctx->dbg, NULL);
    }
    if (ctx->fd >= 0) {
        close(ctx->fd);
    }
    free(ctx->executable_path);
    free(ctx);
}

// source lines <---> machine addesses -----------------------------------------------------------------------------

dwarf_source_location_t* dwarf_address_to_line(dwarf_context_t *ctx, uint64_t address) {
    if (!ctx || !ctx->dbg) return NULL;
    
    Dwarf_Error err = 0;
    Dwarf_Unsigned cu_header_length, abbrev_offset, next_cu_header;
    Dwarf_Half version_stamp, address_size;
    dwarf_source_location_t *result = NULL;
    
    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                &abbrev_offset, &address_size, &next_cu_header,
                                &err) == DW_DLV_OK) {
        
        Dwarf_Die cu_die = NULL;
        if (dwarf_siblingof(ctx->dbg, NULL, &cu_die, &err) != DW_DLV_OK) {
            continue;
        }
        
        Dwarf_Line *lines = NULL;
        Dwarf_Signed line_count = 0;
        if (dwarf_srclines(cu_die, &lines, &line_count, &err) == DW_DLV_OK) {

            for (Dwarf_Signed i = 0; i < line_count; i++) {
                Dwarf_Addr line_addr;
                if (dwarf_lineaddr(lines[i], &line_addr, &err) != DW_DLV_OK)
                    continue;

                /* check end_sequence */
                Dwarf_Bool end_seq = 0;
                dwarf_lineendsequence(lines[i], &end_seq, &err);

                if (line_addr > address)
                    continue;

                bool is_match = false;

                if (end_seq) {
                    /* end_sequence rows have zero-length range */
                    if (address == line_addr)
                        is_match = true;
                } else if (i + 1 < line_count) {
                    /* normal rows: [line_addr, next_addr) */
                    Dwarf_Addr next_addr;
                    if (dwarf_lineaddr(lines[i + 1], &next_addr, &err) == DW_DLV_OK) {
                        if (next_addr > address)
                            is_match = true;
                    }
                } else {
                    /* last row but not end_sequence: treat as zero-length range */
                    if (address == line_addr)
                        is_match = true;
                }

                if (is_match) {
                    char *src_file = NULL;
                    Dwarf_Unsigned lineno = 0, colno = 0;
                    
                    dwarf_linesrc(lines[i], &src_file, &err);
                    dwarf_lineno(lines[i], &lineno, &err);
                    dwarf_lineoff_b(lines[i], &colno, &err);
                    
                    result = malloc(sizeof(dwarf_source_location_t));
                    if (result) {
                        result->file = strdup(src_file ? src_file : "unknown");
                        result->line = lineno;
                        result->column = colno;
                        result->address = line_addr;
                    }

                    dwarf_dealloc(ctx->dbg, lines, DW_DLA_LIST);
                    dwarf_dealloc(ctx->dbg, cu_die, DW_DLA_DIE);
                    
                    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                               &abbrev_offset, &address_size, &next_cu_header,
                                               &err) == DW_DLV_OK) {}
                    return result;
                }
            }

            dwarf_dealloc(ctx->dbg, lines, DW_DLA_LIST);
        }

        dwarf_dealloc(ctx->dbg, cu_die, DW_DLA_DIE);
    }

    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                &abbrev_offset, &address_size, &next_cu_header,
                                &err) == DW_DLV_OK) {}

    return NULL;
}

/* Convert source location to address */
uint64_t dwarf_line_to_address(dwarf_context_t *ctx, const char *file, uint64_t line) {
    int count;
    uint64_t *addresses = dwarf_get_line_addresses(ctx, file, line, &count);
    
    if (addresses && count > 0) {
        uint64_t addr = addresses[0];
        free(addresses);
        return addr;
    }
    
    return 0;  /* Not found */
}

/* Get all addresses for a source line (useful for breakpoints) */
uint64_t* dwarf_get_line_addresses(dwarf_context_t *ctx, const char *file, uint64_t line, int *count) {
    if (!ctx || !ctx->dbg || !count) return NULL;
    
    *count = 0;
    uint64_t *addresses = NULL;
    int capacity = 0;
    
    Dwarf_Error err = 0;
    Dwarf_Unsigned cu_header_length, abbrev_offset, next_cu_header;
    Dwarf_Half version_stamp, address_size;
    
    /* Iterate through all compilation units */
    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                 &abbrev_offset, &address_size, &next_cu_header,
                                 &err) == DW_DLV_OK) {
        
        Dwarf_Die cu_die = NULL;
        if (dwarf_siblingof(ctx->dbg, NULL, &cu_die, &err) != DW_DLV_OK) {
            continue;
        }
        
        Dwarf_Line *lines;
        Dwarf_Signed line_count;
        if (dwarf_srclines(cu_die, &lines, &line_count, &err) == DW_DLV_OK) {
            for (Dwarf_Signed i = 0; i < line_count; i++) {
                char *src_file;
                Dwarf_Unsigned lineno;
                Dwarf_Addr line_addr;
                
                if (dwarf_linesrc(lines[i], &src_file, &err) != DW_DLV_OK ||
                    dwarf_lineno(lines[i], &lineno, &err) != DW_DLV_OK ||
                    dwarf_lineaddr(lines[i], &line_addr, &err) != DW_DLV_OK) {
                    continue;
                }

                const char *filename_only = strrchr(src_file, '/');
                if (filename_only) {
                    filename_only++;  // Skip the '/' character
                } else {
                    filename_only = src_file;  // No path separators, use as-is
                }

                /* Check if this matches our search criteria */
                if (lineno == line && strstr(filename_only, file)) {
                    /* Grow array if needed */
                    if (*count >= capacity) {
                        capacity = capacity == 0 ? 4 : capacity * 2;
                        addresses = realloc(addresses, capacity * sizeof(uint64_t));
                    }
                    addresses[(*count)++] = line_addr;
                }
            }
            dwarf_dealloc(ctx->dbg, lines, DW_DLA_LIST);
        }
        dwarf_dealloc(ctx->dbg, cu_die, DW_DLA_DIE);
    }
    
    /* Reset CU iteration */
    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                &abbrev_offset, &address_size, &next_cu_header,
                                &err) == DW_DLV_OK) {}
    
    return addresses;
}

//varaibles ----------------------------------------------------------------------------------------------------

/* Helper: Recursively search for a variable in a DIE tree */
static dwarf_variable_info_t* find_variable_in_die(Dwarf_Debug dbg, Dwarf_Die die, const char *name, uint64_t pc) {
    Dwarf_Error err = 0;
    Dwarf_Die child;
    
    /* Check current DIE */
    Dwarf_Half tag;
    if (dwarf_tag(die, &tag, &err) == DW_DLV_OK) {
        if (tag == DW_TAG_variable || tag == DW_TAG_formal_parameter) {
            char *var_name = get_die_string(dbg, die, DW_AT_name);
            if (var_name && strcmp(var_name, name) == 0) {
                /* Found it! Extract variable information */
                dwarf_variable_info_t *var = malloc(sizeof(dwarf_variable_info_t));
                var->name = var_name;
                
                /* Get type information */
                Dwarf_Attribute type_attr;
                if (dwarf_attr(die, DW_AT_type, &type_attr, &err) == DW_DLV_OK) {
                    Dwarf_Off type_offset;
                    if (dwarf_global_formref(type_attr, &type_offset, &err) == DW_DLV_OK) {
                        var->type_offset = type_offset;
                        
                        Dwarf_Die type_die;
                        if (dwarf_offdie(dbg, type_offset, &type_die, &err) == DW_DLV_OK) {
                            var->type_name = resolve_type_name(dbg, type_die, 
                                                              &var->is_pointer,
                                                              &var->is_array,
                                                              &var->array_length);
                            
                            /* Get size */
                            Dwarf_Unsigned byte_size;
                            if (get_die_udata(dbg, type_die, DW_AT_byte_size, &byte_size)) {
                                var->size = byte_size;
                            } else {
                                var->size = 0;
                            }
                            
                            dwarf_dealloc(dbg, type_die, DW_DLA_DIE);
                        }
                    }
                    dwarf_dealloc(dbg, type_attr, DW_DLA_ATTR);
                } else {
                    var->type_name = strdup("unknown");
                    var->is_pointer = false;
                    var->is_array = false;
                    var->array_length = -1;
                    var->size = 0;
                    var->type_offset = 0;
                }
                
                /* Get location (address/offset) - simplified, real implementation 
                   would need to evaluate DWARF expressions */
                Dwarf_Unsigned addr;
                if (get_die_udata(dbg, die, DW_AT_location, &addr)) {
                    var->address = addr;
                } else {
                    var->address = 0;
                }
                
                return var;
            }
            free(var_name);
        }
    }
    
    /* Search children recursively */
    if (dwarf_child(die, &child, &err) == DW_DLV_OK) {
        dwarf_variable_info_t *result = find_variable_in_die(dbg, child, name, pc);
        if (result) {
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
            return result;
        }
        
        /* Search siblings */
        Dwarf_Die sibling = child;
        while (dwarf_siblingof(dbg, sibling, &sibling, &err) == DW_DLV_OK) {
            result = find_variable_in_die(dbg, sibling, name, pc);
            if (result) {
                dwarf_dealloc(dbg, sibling, DW_DLA_DIE);
                return result;
            }
        }
        dwarf_dealloc(dbg, child, DW_DLA_DIE);
    }
    
    return NULL;
}

/* Find a variable by name */
dwarf_variable_info_t* dwarf_find_variable(dwarf_context_t *ctx, const char *name, uint64_t pc) {
    if (!ctx || !ctx->dbg || !name) return NULL;
    
    Dwarf_Error err = 0;
    Dwarf_Unsigned cu_header_length, abbrev_offset, next_cu_header;
    Dwarf_Half version_stamp, address_size;
    
    /* Iterate through all compilation units */
    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                 &abbrev_offset, &address_size, &next_cu_header,
                                 &err) == DW_DLV_OK) {
        
        Dwarf_Die cu_die = NULL;
        if (dwarf_siblingof(ctx->dbg, NULL, &cu_die, &err) != DW_DLV_OK) {
            continue;
        }
        
        dwarf_variable_info_t *var = find_variable_in_die(ctx->dbg, cu_die, name, pc);
        dwarf_dealloc(ctx->dbg, cu_die, DW_DLA_DIE);
        
        if (var) {
            /* Reset CU iteration */
            while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                       &abbrev_offset, &address_size, &next_cu_header,
                                       &err) == DW_DLV_OK) {}
            return var;
        }
    }
    
    /* Reset CU iteration */
    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                &abbrev_offset, &address_size, &next_cu_header,
                                &err) == DW_DLV_OK) {}
    
    return NULL;
}

/* Helper: Check if a PC falls within a DIE's address range */
static bool pc_in_die_range(Dwarf_Debug dbg, Dwarf_Die die, uint64_t pc) {
    Dwarf_Error err = 0;
    Dwarf_Addr low_pc, high_pc;
    Dwarf_Half form;
    enum Dwarf_Form_Class formclass;
    
    /* Try to get low_pc */
    Dwarf_Attribute low_attr;
    if (dwarf_attr(die, DW_AT_low_pc, &low_attr, &err) != DW_DLV_OK) {
        return false;
    }
    
    if (dwarf_formaddr(low_attr, &low_pc, &err) != DW_DLV_OK) {
        dwarf_dealloc(dbg, low_attr, DW_DLA_ATTR);
        return false;
    }
    dwarf_dealloc(dbg, low_attr, DW_DLA_ATTR);
    
    /* Try to get high_pc - it can be an address or an offset from low_pc */
    Dwarf_Attribute high_attr;
    if (dwarf_attr(die, DW_AT_high_pc, &high_attr, &err) != DW_DLV_OK) {
        return false;
    }
    
    /* Check what form high_pc is in */
    if (dwarf_whatform(high_attr, &form, &err) != DW_DLV_OK) {
        dwarf_dealloc(dbg, high_attr, DW_DLA_ATTR);
        return false;
    }
    
    formclass = dwarf_get_form_class(4, DW_AT_high_pc, 0, form);
    
    if (formclass == DW_FORM_CLASS_ADDRESS) {
        /* high_pc is an absolute address */
        if (dwarf_formaddr(high_attr, &high_pc, &err) != DW_DLV_OK) {
            dwarf_dealloc(dbg, high_attr, DW_DLA_ATTR);
            return false;
        }
    } else {
        /* high_pc is an offset from low_pc */
        Dwarf_Unsigned offset;
        if (dwarf_formudata(high_attr, &offset, &err) != DW_DLV_OK) {
            dwarf_dealloc(dbg, high_attr, DW_DLA_ATTR);
            return false;
        }
        high_pc = low_pc + offset;
    }
    
    dwarf_dealloc(dbg, high_attr, DW_DLA_ATTR);
    
    /* Check if PC is within range */
    return (pc >= low_pc && pc < high_pc);
}

/* Helper: Extract variable info from a DIE (used for both variables and parameters) */
static dwarf_variable_info_t* extract_variable_from_die(Dwarf_Debug dbg, Dwarf_Die die) {
    Dwarf_Error err = 0;
    
    /* Get the variable name */
    char *var_name = get_die_string(dbg, die, DW_AT_name);
    if (!var_name) {
        return NULL;  /* Skip anonymous variables */
    }
    
    dwarf_variable_info_t *var = malloc(sizeof(dwarf_variable_info_t));
    var->name = var_name;
    
    /* Get type information */
    Dwarf_Attribute type_attr;
    if (dwarf_attr(die, DW_AT_type, &type_attr, &err) == DW_DLV_OK) {
        Dwarf_Off type_offset;
        if (dwarf_global_formref(type_attr, &type_offset, &err) == DW_DLV_OK) {
            var->type_offset = type_offset;
            
            Dwarf_Die type_die;
            if (dwarf_offdie(dbg, type_offset, &type_die, &err) == DW_DLV_OK) {
                var->type_name = resolve_type_name(dbg, type_die, 
                                                  &var->is_pointer,
                                                  &var->is_array,
                                                  &var->array_length);
                
                /* Get size from type */
                Dwarf_Unsigned byte_size;
                if (get_die_udata(dbg, type_die, DW_AT_byte_size, &byte_size)) {
                    var->size = byte_size;
                } else {
                    var->size = 0;
                }
                
                dwarf_dealloc(dbg, type_die, DW_DLA_DIE);
            } else {
                var->type_name = strdup("unknown");
                var->is_pointer = false;
                var->is_array = false;
                var->array_length = -1;
                var->size = 0;
            }
        } else {
            var->type_name = strdup("unknown");
            var->is_pointer = false;
            var->is_array = false;
            var->array_length = -1;
            var->size = 0;
            var->type_offset = 0;
        }
        dwarf_dealloc(dbg, type_attr, DW_DLA_ATTR);
    } else {
        var->type_name = strdup("unknown");
        var->is_pointer = false;
        var->is_array = false;
        var->array_length = -1;
        var->size = 0;
        var->type_offset = 0;
    }
    
    /* Get location - this is simplified and just tries to get a constant offset.
       A complete implementation would evaluate location expressions. */
    Dwarf_Attribute loc_attr;
    if (dwarf_attr(die, DW_AT_location, &loc_attr, &err) == DW_DLV_OK) {
        /* For simplicity, we'll try to extract what we can.
           Real location expressions need full evaluation with dwarf_loclist() */
        Dwarf_Half form;
        if (dwarf_whatform(loc_attr, &form, &err) == DW_DLV_OK) {
            if (form == DW_FORM_exprloc || form == DW_FORM_block1) {
                /* Location expression - would need proper evaluation */
                var->address = 0;  /* Placeholder */
            } else {
                /* Try as a simple constant */
                Dwarf_Unsigned addr;
                if (dwarf_formudata(loc_attr, &addr, &err) == DW_DLV_OK) {
                    var->address = addr;
                } else {
                    var->address = 0;
                }
            }
        } else {
            var->address = 0;
        }
        dwarf_dealloc(dbg, loc_attr, DW_DLA_ATTR);
    } else {
        var->address = 0;
    }
    
    return var;
}

/* Helper: Recursively collect variables from a DIE and its children */
static void collect_variables_from_die(Dwarf_Debug dbg, Dwarf_Die die, 
                                       dwarf_variable_info_t ***vars, 
                                       int *count, int *capacity) {
    Dwarf_Error err = 0;
    Dwarf_Half tag;
    
    /* Check if this DIE is a variable or parameter */
    if (dwarf_tag(die, &tag, &err) == DW_DLV_OK) {
        if (tag == DW_TAG_variable || tag == DW_TAG_formal_parameter) {
            dwarf_variable_info_t *var = extract_variable_from_die(dbg, die);
            if (var) {
                /* Grow array if needed */
                if (*count >= *capacity) {
                    *capacity = (*capacity == 0) ? 8 : (*capacity * 2);
                    *vars = realloc(*vars, (*capacity) * sizeof(dwarf_variable_info_t*));
                }
                (*vars)[(*count)++] = var;
            }
        }
    }
    
    /* Recursively process children (to handle nested lexical blocks) */
    Dwarf_Die child;
    if (dwarf_child(die, &child, &err) == DW_DLV_OK) {
        collect_variables_from_die(dbg, child, vars, count, capacity);
        
        /* Process all siblings of the child */
        Dwarf_Die sibling = child;
        while (dwarf_siblingof(dbg, sibling, &sibling, &err) == DW_DLV_OK) {
            collect_variables_from_die(dbg, sibling, vars, count, capacity);
        }
        
        dwarf_dealloc(dbg, child, DW_DLA_DIE);
    }
}

/* Helper: Find the function DIE that contains the given PC */
static Dwarf_Die find_function_die(Dwarf_Debug dbg, Dwarf_Die die, uint64_t pc) {
    Dwarf_Error err = 0;
    Dwarf_Half tag;
    
    /* Check if this DIE is a subprogram (function) containing our PC */
    if (dwarf_tag(die, &tag, &err) == DW_DLV_OK) {
        if (tag == DW_TAG_subprogram) {
            if (pc_in_die_range(dbg, die, pc)) {
                /* Found it! Return a copy of this DIE */
                Dwarf_Off offset;
                if (dwarf_dieoffset(die, &offset, &err) == DW_DLV_OK) {
                    Dwarf_Die result_die;
                    if (dwarf_offdie(dbg, offset, &result_die, &err) == DW_DLV_OK) {
                        return result_die;
                    }
                }
            }
        }
    }
    
    /* Search children recursively */
    Dwarf_Die child;
    if (dwarf_child(die, &child, &err) == DW_DLV_OK) {
        Dwarf_Die result = find_function_die(dbg, child, pc);
        if (result) {
            dwarf_dealloc(dbg, child, DW_DLA_DIE);
            return result;
        }
        
        /* Search siblings */
        Dwarf_Die sibling = child;
        while (dwarf_siblingof(dbg, sibling, &sibling, &err) == DW_DLV_OK) {
            result = find_function_die(dbg, sibling, pc);
            if (result) {
                dwarf_dealloc(dbg, sibling, DW_DLA_DIE);
                return result;
            }
        }
        
        dwarf_dealloc(dbg, child, DW_DLA_DIE);
    }
    
    return NULL;
}

/* Get all local variables at a given PC */
dwarf_variable_info_t** dwarf_get_local_variables(dwarf_context_t *ctx, uint64_t pc, int *count) {
    if (!ctx || !ctx->dbg || !count) return NULL;
    
    *count = 0;
    dwarf_variable_info_t **vars = NULL;
    int capacity = 0;
    
    Dwarf_Error err = 0;
    Dwarf_Unsigned cu_header_length, abbrev_offset, next_cu_header;
    Dwarf_Half version_stamp, address_size;
    
    /* Iterate through all compilation units to find the one containing our PC */
    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                 &abbrev_offset, &address_size, &next_cu_header,
                                 &err) == DW_DLV_OK) {
        
        Dwarf_Die cu_die = NULL;
        if (dwarf_siblingof(ctx->dbg, NULL, &cu_die, &err) != DW_DLV_OK) {
            continue;
        }
        
        /* Search this compilation unit for a function containing the PC */
        Dwarf_Die func_die = find_function_die(ctx->dbg, cu_die, pc);
        
        if (func_die) {
            /* Found the function! Now collect all variables from it */
            collect_variables_from_die(ctx->dbg, func_die, &vars, count, &capacity);
            
            dwarf_dealloc(ctx->dbg, func_die, DW_DLA_DIE);
            dwarf_dealloc(ctx->dbg, cu_die, DW_DLA_DIE);
            
            /* Reset CU iteration for next call */
            while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                       &abbrev_offset, &address_size, &next_cu_header,
                                       &err) == DW_DLV_OK) {}
            
            return vars;
        }
        
        dwarf_dealloc(ctx->dbg, cu_die, DW_DLA_DIE);
    }
    
    /* Reset CU iteration for next call */
    while (dwarf_next_cu_header(ctx->dbg, &cu_header_length, &version_stamp,
                                &abbrev_offset, &address_size, &next_cu_header,
                                &err) == DW_DLV_OK) {}
    
    return NULL;
}

// free ----------------------------------------------------------------------------------------------------

void dwarf_free_source_location(dwarf_source_location_t *loc) {
    if (!loc) return;
    free(loc->file);
    free(loc);
}

void dwarf_free_variable_info(dwarf_variable_info_t *var) {
    if (!var) return;
    free(var->name);
    free(var->type_name);
    free(var);
}

void dwarf_free_variable_array(dwarf_variable_info_t **vars, int count) {
    if (!vars) return;
    for (int i = 0; i < count; i++) {
        dwarf_free_variable_info(vars[i]);
    }
    free(vars);
}