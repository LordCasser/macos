# External USB-C Trial Boot (`Shared.raw`)

This guide documents a zero-risk, non-destructive way to boot macOS 27.3 on the HUAWEI MateBook E Go (`gaokun3`) from an external USB-C drive before modifying the internal NVMe partition table.

Because `gaokun3` has no public EDL/9008 recovery path, booting from an external USB-C flash drive or SSD lets you validate EL2 handoff, Adreno 690 GPU acceleration, Dual-DSI display, WCN6855 Wi-Fi, HX83121A touch, and the Huawei magnetic keyboard cover without touching internal partitions.

## How It Works

1. **Internal NVMe first, USB-C fallback**: `GaokunNvme` probes the internal NVMe controller first. If a valid `"macOS"` `Apple_APFS` partition matching `GkImages::storeGuid` and `GkImages::storeId` exists on NVMe, `GaokunUsbStore` never touches `usb0-c0`, `usb1-c1`, or `APPS_SMMU`.
2. **External USB-C `Shared.raw` fallback**: When no matching internal NVMe `"macOS"` partition is present, `GaokunNvme` probes the two external Type-C DWC3/xHCI controllers (`usb0-c0`, `SID 0x0820` on `CB101`; `usb1-c1`, `SID 0x0860` on `CB102`) for a USB Mass Storage device carrying an ExFAT partition with `/Shared.raw` in its root directory.
3. **Coexistence with `GaokunCover` and external USB-C**:
   - `CB100` remains exclusively reserved for `GaokunCover` (`usb2-mp`, `12d1:10b8`) and the unused external USB-C port.
   - If a probed port does not contain a matching `/Shared.raw`, `GaokunUsbStore` quiesces and resets xHCI (`HCRST`), restores the port's exact pre-probe `SMR`/`S2CR`/`CB` SMMU state, frees DMA buffers, and releases port ownership.
   - The active boot port is published via `gaokun_usb_store_owned_port()`, so `GaokunCover::publishExternalUsbC()` skips that controller (`c0=usb-store` or `c1=usb-store`) and still publishes the other external USB-C port as a native `AppleUSBXHCI` port.

## 1. Build a Zero-Sudo `Shared.raw` Image (on macOS Host)

Use `tools/make_shared_apfs.py` to build a self-contained 4-volume APFS container (`Macintosh HD`, `Data`, `GK3StageApp`, `GK3StageSysOS`) with a pre-provisioned local admin user and Setup Assistant skipped:

```bash
python3 tools/make_shared_apfs.py \
  --out .build/Shared.raw \
  --layout .build/26C62/layout.json \
  --gib 36
```

- `--gib` controls the container size (36 GiB minimum recommended for trial boot; 64+ GiB if migrating to NVMe).
- `tools/make_shared_apfs.py` writes `.build/26C62/layout.json` with the generated container UUID, `store_guid`, volume UUIDs, and exact byte size. Rebuild the kernel package whenever `layout.json` changes so `GaokunImages.h` matches the image.
- Pass `--fcs-key <path>` if your cryptex decryption key is stored outside `.build/cache/`.

## 2. Export the Boot ESP

Export the UEFI boot files and kernel package (ensure `Wifi.trustcache` is installed when `gaokun-wifi=5` and `gaokun-osk=1` are active):

```bash
python3 tools/esp_export.py \
  --out .build/esp-export \
  --tcblaunch /path/to/tcblaunch.exe \
  --wifi-fw /path/to/ath11k/WCN6855/hw2.1
```

## 3. Prepare the External USB-C Drive

Create two GPT partitions on an external USB-C flash drive or SSD (64 GB+):

1. **Partition 1 (FAT32, 1 GiB, label `MAC27EFI`)**: copy the contents of `.build/esp-export/` to the root of this partition.
2. **Partition 2 (ExFAT, remaining space)**: copy `.build/Shared.raw` to the root directory as `/Shared.raw`.

Plug the drive into either Type-C port (`usb0-c0` or `usb1-c1`) and select the USB drive in the UEFI boot menu (`F12`).

## 4. Expected Behavior & Moving to Internal NVMe

- **First-boot latency on USB flash drives**: First boot creates the `Update` volume and runs initial system setup (`softwareupdated`, `XProtect`, keychains). On a USB 2.0/3.0 flash drive, APFS `tx_flush` can take 1.5–3.5 seconds per transaction, so reaching `WindowServer` / login on the first boot may take 3–4 minutes. Subsequent boots are significantly faster, and an external USB-C NVMe enclosure is faster still.
- **Migrating to internal NVMe**: Once verified on USB-C, you can migrate to internal NVMe by creating a 1 GiB `MAC27EFI` FAT32 partition (`PARTUUID 2064B796-031C-422D-BAFC-A331E5832D5C`, matching `GaokunBootLog.h` BPB and contiguous 4 MiB `GK3LOG.BIN`) and an `Apple_APFS` partition named `"macOS"` whose `PARTUUID` and exact sector count match `.build/26C62/layout.json`, then writing `Shared.raw` into that partition. See `REPRODUCE.md` for internal NVMe layout details.
