ENTRY(kernel_entry)

PHDRS {
    text PT_LOAD FILEHDR PHDRS FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(6);
    stack PT_GNU_STACK FLAGS(6);
}

SECTIONS {
    . = SIZEOF_HEADERS;
    .text : { __text_start = .; KEEP(*(.text.kernel_entry)) *(.text .text.*) __text_end = .; __text_last_byte = . - 1; } :text

    . = ALIGN(4096);
    .rodata : { __rodata_start = .; *(.rodata .rodata.*) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .hash : { *(.hash) } :rodata
    .rela.dyn : { *(.rela.dyn) } :rodata
    __rodata_end = .;
    __rodata_last_byte = . - 1;

    . = ALIGN(4096);
    .data : { __data_start = .; *(.data .data.*) *(.got .got.*) } :data
    .dynamic : { *(.dynamic) } :data :dynamic
    .bss (NOLOAD) : { *(.bss .bss.*) *(COMMON) } :data
    __kernel_end = .;
    __kernel_last_byte = . - 1;
}
