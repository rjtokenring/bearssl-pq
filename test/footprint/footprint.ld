/* Bare layout for footprint measurements; the sizes are not a target's. */
MEMORY
{
	FLASH (rx)  : ORIGIN = 0x08000000, LENGTH = 16M
	RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 16M
}
SECTIONS
{
	.text   : { *(.text .text.*) } > FLASH
	.rodata : { *(.rodata .rodata.*) } > FLASH
	.data   : { *(.data .data.*) } > RAM AT > FLASH
	.bss    : { *(.bss .bss.* COMMON) } > RAM
}
