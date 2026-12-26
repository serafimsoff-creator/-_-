# EFI Shell Mini

Скомпилированный UEFI x64-образ: [`BOOTX64.EFI`](BOOTX64.EFI). Для стандартной
загрузки с USB-накопителя поместите его в каталог `EFI/BOOT/`.

Для пересборки в Ubuntu установите `gnu-efi`, затем выполните из корня репозитория:

```sh
gcc -I/usr/include/efi -I/usr/include/efi/x86_64 \
  -fpic -ffreestanding -fno-stack-protector -fno-stack-check -fshort-wchar \
  -mno-red-zone -maccumulate-outgoing-args -c shell.c -o shell.o
ld -nostdlib -znocombreloc -T /usr/lib/elf_x86_64_efi.lds -shared -Bsymbolic \
  /usr/lib/crt0-efi-x86_64.o shell.o -L/usr/lib -lefi -lgnuefi -o shell.so
objcopy -j .text -j .sdata -j .data -j .dynamic -j .dynsym -j .rel -j .rela \
  -j .reloc --target=efi-app-x86_64 shell.so BOOTX64.EFI
rm shell.o shell.so

```