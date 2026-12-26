/* Imports from the VSH's UI library (PAF.PRX). Its heap lives inside the pool
 * the VSH reserved at boot, where the browser itself allocates from. Version
 * and attribute word copied from htmlviewer_plugin's own scePaf import. */
    .set noreorder
#include "pspimport.s"

    IMPORT_START "scePaf",0x00010011
    IMPORT_FUNC  "scePaf",0xB9DDDCC8,sce_paf_private_malloc
    IMPORT_FUNC  "scePaf",0x412B2F09,sce_paf_private_free
    IMPORT_FUNC  "scePaf",0x0C2CD696,sce_paf_private_memalign
