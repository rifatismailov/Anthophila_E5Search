package docscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/evidence"
	"github.com/rifatismailov/Anthophila_E5Search/internal/intake"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
	"github.com/rifatismailov/Anthophila_E5Search/internal/safefs"
	"github.com/rifatismailov/Anthophila_E5Search/internal/worker"
)

const text = "Розвідувальне зведення про стан підрозділів, особовий склад і місця розташування техніки"

// xorProtector makes plain text in a file visible to the tests.
type xorProtector struct{}

func (xorProtector) Protect(b []byte) ([]byte, error) {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] ^ 0x5A
	}
	return out, nil
}
func (p xorProtector) Unprotect(b []byte) ([]byte, error) { return p.Protect(b) }

type clock struct {
	now   time.Time
	slept []time.Duration
}

func (c *clock) Now() time.Time { return c.now }
func (c *clock) Sleep(ctx context.Context, d time.Duration) error {
	c.slept, c.now = append(c.slept, d), c.now.Add(d)
	return ctx.Err()
}

// faultFS fails the first renames or every delete.
type faultFS struct {
	safefs.OS
	busy     int
	noDelete bool
}

// CheckDir: on Windows a temporary folder belongs to the user who runs the
// tests, so its real ACL is weak (safefs tests the check itself).
func (f *faultFS) CheckDir(dir string) error {
	if err := f.OS.CheckDir(dir); runtime.GOOS != "windows" || !errors.Is(err, safefs.ErrWeakACL) {
		return err
	}
	return nil
}

func (f *faultFS) Rename(from, to string) error {
	if f.busy > 0 {
		f.busy--
		return safefs.ErrBusy
	}
	return f.OS.Rename(from, to)
}

type keptFile struct{ safefs.File }

func (keptFile) Delete() error { return errors.New("power loss") }

func (f *faultFS) Open(p string) (safefs.File, error) {
	file, err := f.OS.Open(p)
	if err == nil && f.noDelete {
		return keptFile{file}, nil
	}
	return file, err
}

type failingQueue struct {
	*queue.Store
	after int
}

func (q *failingQueue) Add(id string, j document.Job, limit int) (bool, error) {
	if q.after == 0 {
		return false, errors.New("disk error")
	}
	q.after--
	return q.Store.Add(id, j, limit)
}

type env struct {
	t         *testing.T
	dir, data string
	fs        *faultFS
	clock     *clock
	log       strings.Builder
	in        *Intake
	svc       *intake.Service
	store     *queue.Store
	results   *result.Store
}

func newEnv(t *testing.T) *env {
	e := &env{t: t, dir: filepath.Join(t.TempDir(), "critical"), data: t.TempDir(), fs: &faultFS{},
		clock: &clock{now: time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)}}
	if err := os.Mkdir(e.dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.restart()
	return e
}

// restart is a new service process over the same folders.
func (e *env) restart() {
	var err error
	if e.store, err = queue.Open(filepath.Join(e.data, "queue.json"), xorProtector{}); err != nil {
		e.t.Fatal(err)
	}
	if err = e.store.RecoverProcessing(); err != nil {
		e.t.Fatal(err)
	}
	logf := func(f string, a ...any) { fmt.Fprintf(&e.log, f+"\n", a...) }
	e.results = result.NewStore(e.resultsPath())
	e.svc = &intake.Service{Queue: e.store, Results: e.results, Now: e.clock.Now, Logf: logf,
		Rejects: intake.NewRejectStore(filepath.Join(e.data, "rejected"), xorProtector{})}
	e.in = &Intake{Dir: e.dir, FS: e.fs, Service: e.svc, Clock: e.clock, Logf: logf, PID: 42}
}

func (e *env) resultsPath() string { return filepath.Join(e.data, "results", "E5Search-results.json") }

func (e *env) write(name string, lines ...string) {
	e.t.Helper()
	if err := os.WriteFile(filepath.Join(e.dir, name), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) cycle() {
	e.t.Helper()
	if err := e.in.Cycle(context.Background()); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) files(dir string) []string {
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, f := range entries {
		names = append(names, f.Name())
	}
	return names
}

func (e *env) want(pending, queueFiles, rejected int) {
	e.t.Helper()
	n, err := e.store.PendingCount()
	if err != nil {
		e.t.Fatal(err)
	}
	q, r := e.files(e.dir), e.files(filepath.Join(e.data, "rejected"))
	if n != pending || len(q) != queueFiles || len(r) != rejected {
		e.t.Fatalf("queued %d (want %d), docscan files %v (want %d), rejected %v (want %d)\n%s", n, pending, q, queueFiles, r, rejected, e.log.String())
	}
}

type match struct{}

func (match) Analyze(_ context.Context, j document.Job) (analyzer.Analysis, error) {
	return analyzer.Analysis{Verdict: analyzer.VerdictCritical, Score: 0.9,
		Matches: []result.Match{{PositionID: "1", Similarity: 0.9, Locator: "char:0-10"}}}, nil
}

func (e *env) work() {
	e.t.Helper()
	p := &worker.Processor{Queue: e.store, Analyzer: match{}, Results: e.results,
		Evidence: evidence.NewStore(filepath.Join(e.data, "evidence"), xorProtector{})}
	for {
		ok, err := p.ProcessOne(context.Background())
		if err != nil {
			e.t.Fatal(err)
		}
		if !ok {
			return
		}
	}
}

func (e *env) events() []map[string]any {
	raw, _ := os.ReadFile(e.resultsPath())
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var m map[string]any
		if l != "" {
			if err := json.Unmarshal([]byte(l), &m); err != nil {
				e.t.Fatal(err)
			}
			out = append(out, m)
		}
	}
	return out
}

func line(n int) string {
	body := fmt.Sprintf("%s %d", text, n)
	b, _ := json.Marshal(map[string]any{
		"schema_version": "2.0",
		"document":       map[string]any{"name": "a.docx", "format": "docx", "size_bytes": 10, "sha256": fmt.Sprintf("%064x", n), "path": `C:\Docs\a.docx`},
		"metadata":       map[string]any{"title": body, "source": "yara", "created_at": "2026-10-12T08:30:00Z", "yara_matches": []string{"crit_a", "crit_b"}},
		"text_info":      map[string]any{"total_chars": len([]rune(body)), "fragment_count": 1},
		"fragments":      []any{map[string]any{"index": 0, "start": 0, "end": len([]rune(body)), "text": body}},
	})
	return string(b)
}

func TestTakesQueueAndDeletesFile(t *testing.T) {
	e := newEnv(t)
	e.cycle() // nothing there
	e.write(queueName, line(1), line(2), "", line(3))
	e.cycle()
	e.want(3, 0, 0)
	_, job, _, err := e.store.ClaimNext()
	if err != nil || job.Metadata["source"] != "docscan" || job.Metadata["intake"] != "docscan-queue" {
		t.Fatalf("metadata %v %v", job.Metadata, err)
	}
}

func TestMissingFolderIsQuiet(t *testing.T) {
	e := newEnv(t)
	os.Remove(e.dir)
	e.cycle()
	if e.log.Len() != 0 {
		t.Fatal(e.log.String())
	}
}

func TestBusyFileIsRetried(t *testing.T) {
	e := newEnv(t)
	e.write(queueName, line(1))
	e.fs.busy = 3
	e.cycle()
	e.want(1, 0, 0)
	if len(e.clock.slept) != 3 || e.clock.slept[0] != time.Second {
		t.Fatalf("pauses %v", e.clock.slept)
	}
	// busy for a whole cycle: critical.json stays as it is until the next one
	e.write(queueName, line(2))
	e.fs.busy = 10
	e.cycle()
	e.want(1, 1, 0)
	if e.files(e.dir)[0] != queueName {
		t.Fatal(e.files(e.dir))
	}
	e.cycle()
	e.want(2, 0, 0)
}

func TestInvalidLinesAreRejectedEncrypted(t *testing.T) {
	e := newEnv(t)
	badLength := strings.Replace(line(2), `"start":0`, `"start":1`, 1)
	unknown := strings.Replace(line(3), `"metadata"`, `"extra":1,"metadata"`, 1)
	e.write(queueName, line(1), badLength, unknown, line(4)[:200], line(5))
	e.cycle()
	e.want(2, 0, 3)
	raw, _ := os.ReadFile(filepath.Join(e.data, "rejected", "20261225T100000Z-42-2.bin"))
	if plain, _ := (xorProtector{}).Unprotect(raw); string(plain) != badLength {
		t.Fatal("the rejected line is not kept as it was")
	}
	if log := e.log.String(); !strings.Contains(log, "line=2 sha256="+fmt.Sprintf("%064x", 2)) || !strings.Contains(log, "line=4 sha256=unknown") {
		t.Fatal(log)
	}
	ev := e.events()
	if len(ev) != 3 || ev[0]["status"] != "rejected" || ev[0]["intake"] != "docscan-queue" || ev[0]["error_code"] != "invalid_document" {
		t.Fatalf("%v", ev)
	}
}

func TestCrashAndRestartLoseAndDuplicateNothing(t *testing.T) {
	bad := `{"broken`
	for name, crash := range map[string]func(*env){
		"after the rename": func(e *env) {
			os.Rename(filepath.Join(e.dir, queueName), filepath.Join(e.dir, "critical.sending-20261225T095900Z-7.json"))
		},
		"in the middle of the file": func(e *env) {
			e.svc.Queue = &failingQueue{Store: e.store, after: 1}
			if e.in.Cycle(context.Background()) == nil {
				t.Fatal("the queue failure was not reported")
			}
			e.want(1, 1, 1)
		},
		"before the delete": func(e *env) {
			e.fs.noDelete = true
			if e.in.Cycle(context.Background()) == nil {
				t.Fatal("the delete failure was not reported")
			}
			e.want(3, 1, 1)
		},
		"before the delete, after the analysis": func(e *env) {
			e.fs.noDelete = true
			_ = e.in.Cycle(context.Background())
			e.work()
			e.want(0, 1, 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.write(queueName, line(1), bad, line(2), line(3))
			crash(e)
			e.fs.noDelete = false
			e.restart()
			e.write(queueName, line(9)) // DocScan went on writing
			e.cycle()
			e.work()
			e.want(0, 0, 1)
			seen := map[string]int{}
			for _, ev := range e.events() {
				doc, _ := ev["document"].(map[string]any)
				seen[fmt.Sprint(doc["sha256"])]++
			}
			if len(seen) != 5 {
				t.Fatalf("events %v", seen)
			}
			for sha, n := range seen {
				if n != 1 {
					t.Fatalf("%s: %d events", sha, n)
				}
			}
		})
	}
}

func TestUnsafeFilesAreNotTouched(t *testing.T) {
	for _, name := range []string{queueName, "critical.sending-20261225T095900Z-7.json"} {
		for kind, link := range map[string]func(string, string) error{"symlink": os.Symlink, "hard link": os.Link} {
			t.Run(kind+" "+name, func(t *testing.T) {
				e := newEnv(t)
				target := filepath.Join(e.data, "system")
				os.WriteFile(target, []byte(line(1)+"\n"), 0o600)
				if err := link(target, filepath.Join(e.dir, name)); err != nil {
					t.Skip(err)
				}
				e.cycle()
				e.cycle()
				e.want(0, 1, 0)
				if e.files(e.dir)[0] != name {
					t.Fatal("the link was renamed")
				}
				if _, err := os.Stat(target); err != nil {
					t.Fatal(err)
				}
				if n := strings.Count(e.log.String(), "unsafe path"); n != 1 {
					t.Fatalf("logged %d times: %s", n, e.log.String())
				}
			})
		}
	}
}

type weakFS struct{ safefs.OS }

func (weakFS) CheckDir(string) error { return safefs.ErrWeakACL }

func TestWeakFolderACL(t *testing.T) {
	e := newEnv(t)
	e.write(queueName, line(1))
	e.in.FS = weakFS{}
	for i := 0; i < 3; i++ {
		e.cycle()
	}
	if n := strings.Count(e.log.String(), "queue folder ACL is weak"); n != 1 {
		t.Fatalf("logged %d times within an hour", n)
	}
	e.clock.now = e.clock.now.Add(time.Hour)
	e.cycle()
	if n := strings.Count(e.log.String(), "queue folder ACL is weak"); n != 2 {
		t.Fatalf("logged %d times after an hour", n)
	}
	e.want(0, 1, 0)
	if e.files(e.dir)[0] != queueName {
		t.Fatal("the file was taken")
	}
}

func TestLongLineIsRejectedInParts(t *testing.T) {
	e := newEnv(t)
	long := strings.Repeat("x", 5<<20)
	e.in.MaxLine = 2 << 20
	e.write(queueName, line(1), long, line(2))
	e.cycle()
	e.want(2, 0, 3)
	var got []byte
	for i := 1; i <= 3; i++ {
		b, err := os.ReadFile(filepath.Join(e.data, "rejected", fmt.Sprintf("20261225T100000Z-42-2.%d.bin", i)))
		if err != nil {
			t.Fatal(err)
		}
		b, _ = xorProtector{}.Unprotect(b)
		got = append(got, b...)
	}
	if string(got) != long {
		t.Fatal("the parts do not make up the line")
	}
}

func TestMergedLine(t *testing.T) {
	invalid := strings.Replace(line(2), `"start":0`, `"start":1`, 1)
	for name, c := range map[string]struct {
		line             string
		queued, rejected int
	}{
		"two documents":             {line(1) + line(2), 2, 0},
		"document and a cut one":    {line(1) + line(2)[:200], 1, 1},
		"invalid one in the middle": {line(1) + invalid + line(3), 2, 1},
		"many values":               {line(1) + strings.Repeat("{}", 500), 1, maxPieces},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.write(queueName, c.line, line(8))
			// a crash before the delete: the same pieces must be recognised
			e.fs.noDelete = true
			if e.in.Cycle(context.Background()) == nil {
				t.Fatal("the delete failure was not reported")
			}
			e.want(c.queued+1, 1, c.rejected)
			e.fs.noDelete = false
			e.restart()
			e.cycle()
			e.want(c.queued+1, 0, c.rejected)
			if n := len(e.events()); n != c.rejected {
				t.Fatalf("%d rejection events", n)
			}
		})
	}
}

func TestCutDocumentIsKeptWhole(t *testing.T) {
	e := newEnv(t)
	cut := line(2)[:200]
	e.write(queueName, line(1)+cut)
	e.cycle()
	raw, err := os.ReadFile(filepath.Join(e.data, "rejected", "20261225T100000Z-42-1.2.bin"))
	if plain, _ := (xorProtector{}).Unprotect(raw); err != nil || string(plain) != cut {
		t.Fatalf("%v %q", err, plain)
	}
}

func TestCycleSizeLimit(t *testing.T) {
	e := newEnv(t)
	e.write(queueName, line(1), line(2), line(3))
	e.in.MaxCycle = int64(len(line(1)) + 10)
	e.cycle()
	e.want(2, 1, 0)
	e.cycle()
	e.want(3, 0, 0)
}

func TestFullQueueWaitsAndKeepsFile(t *testing.T) {
	e := newEnv(t)
	e.svc.MaxQueued = 2
	e.write(queueName, line(1), line(2), line(3))
	e.cycle()
	e.cycle()
	e.want(2, 1, 0)
	if n := strings.Count(e.log.String(), "queue is full"); n != 1 {
		t.Fatalf("logged %d times", n)
	}
	e.work()
	e.cycle()
	e.want(1, 0, 0)
	e.work()
	if len(e.events()) != 3 {
		t.Fatal(e.events())
	}
}

func TestEventFieldsAndNoTextAnywhere(t *testing.T) {
	e := newEnv(t)
	// a refused line whose unknown key, number and hash are document text
	leaky := strings.Replace(line(2), `"document":{`, `"`+text+`":1,"document":{`, 1)
	badType := strings.Replace(line(3), `"size_bytes":10`, `"size_bytes":"`+text+`"`, 1)
	badSHA := strings.Replace(line(4), fmt.Sprintf("%064x", 4), text, 1)
	badDate := strings.Replace(line(5), "2026-10-12T08:30:00Z", text, 1)
	badRule := strings.Replace(line(6), "crit_a", text, 1)
	e.write(queueName, line(1), leaky, badType, badSHA, badDate, badRule)
	e.cycle()
	e.work()
	e.want(0, 0, 3)

	results, _ := os.ReadFile(e.resultsPath())
	r := []rune(text)
	for i := 0; i+20 <= len(r); i++ {
		piece := string(r[i : i+20])
		if strings.Contains(e.log.String(), piece) {
			t.Fatalf("text in the log: %s", e.log.String())
		}
		if strings.Contains(string(results), piece) {
			t.Fatalf("text in the results: %s", results)
		}
	}
	if strings.Contains(string(results), "null") {
		t.Fatalf("null in the results: %s", results)
	}
	host, _ := os.Hostname()
	if h := os.Getenv("COMPUTERNAME"); h != "" {
		host = h
	}
	for _, ev := range e.events() {
		if ev["source"] != "e5search" || ev["host"] != host || ev["intake"] != "docscan-queue" {
			t.Fatalf("%v", ev)
		}
		if _, has := ev["file"]; has {
			t.Fatal("file is a keyword in the Wazuh index")
		}
		if doc, _ := ev["document"].(map[string]any); doc["sha256"] == fmt.Sprintf("%064x", 1) {
			ds := ev["docscan"].(map[string]any)
			if fmt.Sprint(ds["rules"]) != "[crit_a crit_b]" || ds["path"] != `C:\Docs\a.docx` {
				t.Fatalf("%v", ds)
			}
		}
	}
}
