package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"golang.org/x/sys/windows"
)

const pipeBufferSize = 64 * 1024

func listenPlatform(ctx context.Context, pipeName string, handler Handler) error {
	if !strings.HasPrefix(pipeName, `\\.\pipe\`) {
		return fmt.Errorf("pipe name must start with \\\\.\\pipe\\")
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		name, err := windows.UTF16PtrFromString(pipeName)
		if err != nil {
			return err
		}
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)")
		if err != nil {
			return fmt.Errorf("create pipe ACL: %w", err)
		}
		attrs := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
		pipe, err := windows.CreateNamedPipe(name, windows.PIPE_ACCESS_DUPLEX,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			1, pipeBufferSize, pipeBufferSize, 0, &attrs)
		if err != nil {
			return fmt.Errorf("create named pipe: %w", err)
		}
		closed := make(chan struct{})
		go func(h windows.Handle) {
			select {
			case <-ctx.Done():
				_ = windows.CancelIoEx(h, nil)
				_ = windows.CloseHandle(h)
			case <-closed:
			}
		}(pipe)
		if err := windows.ConnectNamedPipe(pipe, nil); err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			close(closed)
			windows.CloseHandle(pipe)
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("connect named pipe: %w", err)
		}
		file := os.NewFile(uintptr(pipe), pipeName)
		if file == nil {
			close(closed)
			windows.CloseHandle(pipe)
			return errors.New("wrap named pipe handle")
		}
		handleRequest(file, handler)
		close(closed)
		_ = windows.DisconnectNamedPipe(pipe)
		_ = file.Close()
		if ctx.Err() != nil {
			return nil
		}
	}
}

func submitPlatform(pipeName string, job document.Job, response *SubmitResponse) error {
	var file *os.File
	var lastErr error
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		name, err := windows.UTF16PtrFromString(pipeName)
		if err != nil {
			return err
		}
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
		if err == nil {
			file = os.NewFile(uintptr(h), pipeName)
			break
		}
		lastErr = err
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return fmt.Errorf("connect to E5Search service: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if file == nil {
		return fmt.Errorf("E5Search service pipe unavailable: %w", lastErr)
	}
	defer file.Close()
	if err := json.NewEncoder(file).Encode(job); err != nil {
		return fmt.Errorf("send document job: %w", err)
	}
	if err := json.NewDecoder(bufio.NewReader(file)).Decode(response); err != nil {
		return fmt.Errorf("read service response: %w", err)
	}
	if !response.Accepted {
		return fmt.Errorf("service rejected document: %s", response.Error)
	}
	return nil
}

func probePlatform(pipeName string) error {
	name, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return fmt.Errorf("E5Search intake unavailable: %w", err)
	}
	return windows.CloseHandle(h)
}

func handleRequest(file *os.File, handler Handler) {
	response := SubmitResponse{}
	reader := io.LimitReader(file, document.MaxRequestBytes+1)
	var job document.Job
	if err := json.NewDecoder(reader).Decode(&job); err != nil {
		response.Error = "invalid request JSON"
		_ = json.NewEncoder(file).Encode(response)
		return
	}
	if err := job.Validate(); err != nil {
		response.Error = err.Error()
		_ = json.NewEncoder(file).Encode(response)
		return
	}
	response, err := handler(job)
	if err != nil {
		response.Accepted = false
		response.Error = err.Error()
	}
	_ = json.NewEncoder(file).Encode(response)
}
