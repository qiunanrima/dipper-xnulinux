# Additional Xiaomi Mi 8 source

The 18 entries in `SHA256SUMS.windows` are board-side source files taken from the project checkout. The original integrity manifest still applies to the first snapshot.

- `drivers/display/`: framebuffer diagnostics and test patterns. No image assets or built binaries are included; these are not evidence of GPU rendering.
- `linux/host/`: original Linux 4.9 built-in host probe.
- `linux/16k/`: experimental bootstrap mapping, DMA granule and GPS wire-capacity patches, and build/audit scripts. This is not proof of a successful 16 KiB device boot.
- `linux/variants/`: Android USB accessory-function overlay.
