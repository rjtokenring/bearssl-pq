/* Bare layout for footprint measurements; the sizes are not a target's.
   Xtensa literal pools count as code, and must come before it (l32r
   reaches backwards only); RISC-V small data (.s*) counts with the rest.
   footprint.sh fails if any other allocated section is not empty. */
MEMORY
{
	FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 16M
	RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 16M
}
SECTIONS
{
	.text   : { *(.literal .literal.* .text .text.*) } > FLASH
	.rodata : { *(.rodata .rodata.* .srodata .srodata.*) } > FLASH
	.data   : { *(.data .data.* .sdata .sdata.*) } > RAM AT > FLASH
	.bss    : { *(.bss .bss.* .sbss .sbss.* COMMON) } > RAM
}
