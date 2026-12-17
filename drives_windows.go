//go:build windows

package main

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

// listDrives returns removable drives and fixed drives other than the system drive.
func listDrives() []driveInfo {
	var out []driveInfo
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		t := windows.GetDriveType(p)
		if (t != windows.DRIVE_REMOVABLE && t != windows.DRIVE_FIXED) || isSystemDrive(root) {
			continue
		}
		name := root[:2]
		label := make([]uint16, 261)
		if windows.GetVolumeInformation(p, &label[0], uint32(len(label)), nil, nil, nil, nil, 0) == nil {
			if l := windows.UTF16ToString(label); l != "" {
				name = l + " (" + root[:2] + ")"
			}
		}
		free, total := diskSpace(root)
		out = append(out, driveInfo{path: root, name: name, free: free, total: total})
	}
	return out
}

func diskSpace(p string) (free, total uint64) {
	ptr, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return 0, 0
	}
	var avail, tot, totFree uint64
	if windows.GetDiskFreeSpaceEx(ptr, &avail, &tot, &totFree) != nil {
		return 0, 0
	}
	return avail, tot
}

func isSystemDrive(p string) bool {
	sys := os.Getenv("SystemDrive")
	if sys == "" {
		sys = "C:"
	}
	return strings.EqualFold(strings.TrimRight(p, `\/`), sys)
}
