    .section .text.fault_test,"ax"
    .balign 4
    .global k18_test_fault
    .type k18_test_fault,%function
k18_test_fault:
    brk     #0x18
.Lfault_returned:
    b       .Lfault_returned

    .section .note.GNU-stack,"",%progbits
