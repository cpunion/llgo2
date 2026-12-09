package firmware

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
)

// WriteDFUZip converts an embedded ELF file into a Nordic nRF52 DFU `.zip`
// firmware package containing `application.bin`, `application.dat` (init packet
// with CRC16-CCITT), and `manifest.json` (compatible with adafruit-nrfutil / nrfutil).
func WriteDFUZip(elfPath, outPath string) error {
	_, rom, err := ExtractROM(elfPath)
	if err != nil {
		return err
	}
	return WriteDFUZipFromBytes(rom, outPath)
}

// WriteDFUZipFromBytes packages raw firmware bytes into a Nordic DFU `.zip`.
func WriteDFUZipFromBytes(rom []byte, outPath string) error {
	// Legacy Nordic DFU init packet (14 bytes):
	// device_type(u16)=0xFFFF, device_rev(u16)=0xFFFF, app_version(u32)=0xFFFFFFFF,
	// sd_len(u16)=1, sd_req[0](u16)=0xFFFE (any softdevice), crc16(u16).
	var dat [14]byte
	binary.LittleEndian.PutUint16(dat[0:2], 0xFFFF)
	binary.LittleEndian.PutUint16(dat[2:4], 0xFFFF)
	binary.LittleEndian.PutUint32(dat[4:8], 0xFFFFFFFF)
	binary.LittleEndian.PutUint16(dat[8:10], 1)
	binary.LittleEndian.PutUint16(dat[10:12], 0xFFFE)
	binary.LittleEndian.PutUint16(dat[12:14], crc16CCITT(rom))

	manifest := map[string]any{
		"manifest": map[string]any{
			"application": map[string]any{
				"bin_file": "application.bin",
				"dat_file": "application.dat",
				"init_packet_data": map[string]any{
					"application_version": 0xFFFFFFFF,
					"device_revision":     0xFFFF,
					"device_type":         0xFFFF,
					"firmware_crc16":      binary.LittleEndian.Uint16(dat[12:14]),
					"softdevice_req":      []uint16{0xFFFE},
				},
			},
			"dfu_version": 0.5,
		},
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("firmware: marshal DFU manifest: %w", err)
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	addFile := func(name string, content []byte) error {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		_, err = w.Write(content)
		return err
	}
	if err := addFile("application.bin", rom); err != nil {
		return err
	}
	if err := addFile("application.dat", dat[:]); err != nil {
		return err
	}
	if err := addFile("manifest.json", manifestBytes); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(outPath, buf.Bytes(), 0o644)
}

func crc16CCITT(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc = (crc >> 8) | (crc << 8)
		crc ^= uint16(b)
		crc ^= (crc & 0xFF) >> 4
		crc ^= crc << 12
		crc ^= (crc & 0xFF) << 5
	}
	return crc
}
