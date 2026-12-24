package keyper

import "golang.org/x/sys/windows"

// Exclusive sharing and delete-on-close also release a ticket on process exit.
func lockPrompt(path string) func() {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.DELETE, 0, nil, windows.OPEN_ALWAYS,
		windows.FILE_FLAG_DELETE_ON_CLOSE|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil
	}
	return func() { windows.CloseHandle(h) }
}
