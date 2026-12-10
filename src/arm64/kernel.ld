OUTPUT_ARCH(aarch64)
ENTRY(kernel_entry)
PHDRS {
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x1000;
    .text : {
        __k18_text_start = .;
        KEEP(*(.text.entry)) *(.text .text.*)
        __k18_text_end = .;
    } :text
    . = ALIGN(0x1000);
    .rodata : {
        __k18_rodata_start = .;
        *(.rodata .rodata.*)
        __k18_rodata_end = .;
    } :rodata
    . = ALIGN(0x1000);
    .data : {
        __k18_data_start = .;
        *(.data .data.*)
    } :data
    .bss (NOLOAD) : {
        . = ALIGN(16);
        __k18_net_runtime_bss_start = .;
        *(.bss.k18_net_runtime)
        __k18_net_runtime_bss_end = .;
        *(.bss .bss.* COMMON)
        __k18_data_end = .;
    } :data
    __k18_text_map_start = ADDR(.text);
    __k18_text_map_end = ADDR(.rodata);
    __k18_rodata_map_start = ADDR(.rodata);
    __k18_rodata_map_end = ADDR(.data);
    __k18_data_map_start = ADDR(.data);
    __k18_data_map_end = ALIGN(0x1000);
    . = __k18_data_map_end;
    __k18_kernel_start = ADDR(.text);
    __k18_kernel_end = .;
    PROVIDE(__k18_net_runtime_dma_reserved_bytes = 0);
    ASSERT(__k18_net_runtime_bss_end - __k18_net_runtime_bss_start <= 1152,
           "K18 network runtime exceeds its BSS budget")
    ASSERT(__k18_net_runtime_dma_reserved_bytes <= 65536,
           "K18 network DMA epochs exceed their physical memory budget")
    /DISCARD/ : { *(.dynamic .dynsym .dynstr .gnu.hash .hash) }
}
