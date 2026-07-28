ENTRY(Reset);

MEMORY
{
  FLASH : ORIGIN = 0x08000000, LENGTH = 256K
  RAM   : ORIGIN = 0x20000000, LENGTH = 64K
}

SECTIONS
{
  .text : {
    KEEP(*(.vector_table.reset));
    *(.text .text.*);
    *(.rodata .rodata.*);
  } > FLASH

  .data : {
    *(.data .data.*);
  } > RAM AT > FLASH

  .bss (NOLOAD) : {
    *(.bss .bss.*);
  } > RAM

  /DISCARD/ : {
    *(.ARM.exidx .ARM.exidx.*);
    *(.comment);
  }
}
