// Package docscan takes the queue file of DocScan. DocScan only appends lines
// to critical.json; this package renames the file, hands every line to the
// intake service and deletes the file once all lines are safely stored.
//
// The file holds the full plain text of documents, so nothing here copies it,
// logs its content or keeps it longer than needed.
package docscan

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/intake"
	"github.com/rifatismailov/Anthophila_E5Search/internal/safefs"
)

const (
	queueName     = "critical.json"
	cycleInterval = 5 * time.Second
	renameTries   = 10
	renamePause   = time.Second
	logEvery      = time.Hour // for a condition that lasts
)

var sendingName = regexp.MustCompile(`^critical\.sending-([A-Za-z0-9-]{1,64})\.json$`)

// Service is the part of intake.Service used here.
type Service interface {
	Accept(document.Job, intake.Source) (string, error)
	SaveRejected(name string, data []byte) error
	Reject(intake.Rejection, intake.Source) error
}

// Clock is replaced in tests.
type Clock interface {
	Now() time.Time
	// Sleep returns early with the context error.
	Sleep(context.Context, time.Duration) error
}

type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }
func (SystemClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

type Intake struct {
	Dir     string
	FS      safefs.FS
	Service Service
	Clock   Clock
	Logf    func(string, ...any)
	PID     int

	MaxLine  int   // bytes of one line; 0 is document.MaxRequestBytes
	MaxCycle int64 // bytes read in one cycle; 0 is 1 GiB

	// at is where a file that did not fit into one cycle continues. It is only
	// an optimisation: after a restart the file is read from the start, and the
	// service recognises the lines it already has.
	at     position
	logged map[string]time.Time
}

type position struct {
	name   string
	size   int64
	offset int64
	line   int
}

// Run takes the queue now and then every five seconds until ctx is done.
func (in *Intake) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := in.Cycle(ctx); err != nil && ctx.Err() == nil {
			in.logHourly(err.Error(), "docscan queue: %v; will retry", err)
		}
		if in.Clock.Sleep(ctx, cycleInterval) != nil {
			return
		}
	}
}

// Cycle finishes the files taken earlier, then takes the current one.
func (in *Intake) Cycle(ctx context.Context) error {
	switch err := in.FS.CheckDir(in.Dir); {
	case errors.Is(err, os.ErrNotExist):
		return nil // DocScan is not installed or has not started yet
	case errors.Is(err, safefs.ErrWeakACL):
		in.logHourly("acl", "docscan queue: queue folder ACL is weak, not reading it: %v", err)
		return nil
	case errors.Is(err, safefs.ErrUnsafe):
		in.logHourly("unsafe "+in.Dir, "docscan queue: %v, not reading it", err)
		return nil
	case err != nil:
		return err
	}
	names, err := in.FS.List(in.Dir)
	if err != nil {
		return err
	}
	budget := in.MaxCycle
	if budget <= 0 {
		budget = 1 << 30
	}
	sort.Strings(names) // the names start with the time: oldest first
	for _, name := range names {
		if !sendingName.MatchString(name) {
			continue
		}
		if done, err := in.process(ctx, name, &budget); err != nil || !done {
			return err
		}
	}
	name, err := in.claim(ctx)
	if err != nil || name == "" {
		return err
	}
	_, err = in.process(ctx, name, &budget)
	return err
}

// claim renames critical.json and returns the new name, or "" when there is
// nothing to take now.
func (in *Intake) claim(ctx context.Context) (string, error) {
	from := filepath.Join(in.Dir, queueName)
	for try := 1; ; try++ {
		err := in.FS.Inspect(from)
		if err == nil {
			name := fmt.Sprintf("critical.sending-%s-%d.json", in.Clock.Now().UTC().Format("20060102T150405Z"), in.PID)
			if err = in.FS.Rename(from, filepath.Join(in.Dir, name)); err == nil {
				return name, nil
			}
		}
		switch {
		case errors.Is(err, os.ErrNotExist):
			return "", nil
		case errors.Is(err, safefs.ErrUnsafe):
			in.logHourly("unsafe "+from, "docscan queue: %v, not reading it", err)
			return "", nil
		case !errors.Is(err, safefs.ErrBusy):
			return "", err
		case try == renameTries:
			return "", nil // DocScan is writing; the next cycle tries again
		}
		if err := in.Clock.Sleep(ctx, renamePause); err != nil {
			return "", err
		}
	}
}

// process hands the lines of one taken file to the service and deletes the file
// when all of them are stored. done is false when the rest is for a later cycle.
func (in *Intake) process(ctx context.Context, name string, budget *int64) (done bool, err error) {
	path := filepath.Join(in.Dir, name)
	f, err := in.FS.Open(path)
	if errors.Is(err, safefs.ErrUnsafe) {
		// Left in place for an administrator; the other files go on.
		in.logHourly("unsafe "+path, "docscan queue: %v, not reading it", err)
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	size, err := f.Size()
	if err != nil {
		return false, err
	}
	if in.at.name != name || in.at.size != size {
		in.at = position{name: name, size: size}
	}
	if _, err := f.Seek(in.at.offset, io.SeekStart); err != nil {
		return false, err
	}
	key := sendingName.FindStringSubmatch(name)[1]
	r := bufio.NewReaderSize(f, 1<<20)
	for {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if in.at.offset >= size {
			break
		}
		if *budget <= 0 {
			return false, nil
		}
		n, err := in.line(r, key, in.at.line+1)
		if errors.Is(err, intake.ErrQueueFull) {
			in.logHourly("full", "docscan queue: the encrypted queue is full, waiting; %s is kept", name)
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("%s line %d: %w", name, in.at.line+1, err)
		}
		if n == 0 {
			return false, fmt.Errorf("%s: %w", name, io.ErrUnexpectedEOF)
		}
		in.at.offset += n
		in.at.line++
		*budget -= n
	}
	if err := f.Delete(); err != nil {
		return false, fmt.Errorf("delete %s: %w", name, err)
	}
	in.Logf("docscan queue: %s done, %d lines", name, in.at.line)
	in.at = position{}
	return true, nil
}

// line reads one line and returns its length once the line is stored: queued,
// or encrypted in the rejected folder.
func (in *Intake) line(r *bufio.Reader, key string, number int) (int64, error) {
	max := in.MaxLine
	if max <= 0 {
		max = document.MaxRequestBytes
	}
	src := intake.Source{Intake: intake.DocScanQueue, Key: fmt.Sprintf("%s:%d", key, number)}
	base := fmt.Sprintf("%s-%d", key, number)

	var buf []byte
	var total int64
	parts := 0
	savePart := func() error {
		parts++
		err := in.Service.SaveRejected(fmt.Sprintf("%s.%d.bin", base, parts), buf)
		buf = buf[:0]
		return err
	}
	for {
		chunk, err := r.ReadSlice('\n')
		total += int64(len(chunk))
		if err != nil && err != io.EOF && err != bufio.ErrBufferFull {
			return 0, err
		}
		ended := err != bufio.ErrBufferFull
		if ended {
			chunk = bytes.TrimSuffix(chunk, []byte("\n"))
		}
		// A line over the limit is never held whole: it is stored in parts.
		if len(buf) > 0 && len(buf)+len(chunk) > max {
			if err := savePart(); err != nil {
				return 0, err
			}
		}
		buf = append(buf, chunk...)
		if ended {
			break
		}
	}
	if parts > 0 || len(buf) > max {
		if len(buf) > 0 {
			if err := savePart(); err != nil {
				return 0, err
			}
		}
		return total, in.Service.Reject(intake.Rejection{Name: base + ".*.bin", Line: number,
			Reason: fmt.Sprintf("line is longer than %d bytes", max), Code: "line_too_long"}, src)
	}
	if len(bytes.TrimSpace(buf)) == 0 {
		return total, nil
	}
	job, err := document.DecodeStrict(buf)
	if err == nil {
		if _, err = in.Service.Accept(job, src); err == nil {
			return total, nil
		}
		if !errors.Is(err, intake.ErrInvalid) {
			return 0, err
		}
	}
	if saveErr := in.Service.SaveRejected(base+".bin", buf); saveErr != nil {
		return 0, saveErr
	}
	return total, in.Service.Reject(intake.Rejection{Name: base + ".bin", Line: number, SHA256: document.SHA256Of(buf),
		Reason: err.Error(), Code: "invalid_document"}, src)
}

// logHourly logs a condition that lasts at most once an hour.
func (in *Intake) logHourly(key, format string, args ...any) {
	now := in.Clock.Now()
	if last, ok := in.logged[key]; ok && now.Sub(last) < logEvery {
		return
	}
	if in.logged == nil || len(in.logged) > 1000 {
		in.logged = map[string]time.Time{}
	}
	in.logged[key] = now
	in.Logf(format, args...)
}
