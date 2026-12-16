package audit_test

import (
	"bytes"
	"log"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/trilitech/Sieve/internal/audit"
	"github.com/trilitech/Sieve/internal/database"
)

func TestAuditRetention(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, err := database.New(filepath.Join(t.TempDir(), "audit.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		exec := func(query string) {
			t.Helper()
			if _, err := db.Exec(query); err != nil {
				t.Fatal(err)
			}
		}
		seed := func(age string) {
			exec("INSERT INTO audit_log(timestamp,token_id,token_name,connection_id,operation,params,policy_result,response_summary) VALUES(datetime('now','" + age + "'),'t','name','search','proxy:GET:/private','legacyWords','bad_request','https://example.invalid/?q=legacyWords')")
		}
		seed("-30 days")
		seed("-29 days")
		exec("CREATE TEMP TABLE saved AS SELECT id,timestamp FROM audit_log WHERE id=2")
		check := func(stage string) {
			t.Helper()
			var n int
			if err := db.QueryRow("SELECT count(*) FROM audit_log").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("%s: have %d rows, want one", stage, n)
			}
			if err := db.QueryRow("SELECT count(*) FROM audit_log JOIN saved USING(id,timestamp) WHERE params IS NULL AND response_summary IS NULL AND operation='proxy' AND policy_result='bad_request'").Scan(&n); err != nil || n != 1 {
				t.Errorf("%s: missing scrubbed original row", stage)
			}
		}
		var buf bytes.Buffer
		old := log.Writer()
		log.SetOutput(&buf)
		defer log.SetOutput(old)
		logger := audit.NewLogger(db)
		exec("CREATE TRIGGER blocked_boot BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(FAIL,'legacyWords'); END")
		go func() {
			time.Sleep(30 * time.Second)
			if _, err := db.Exec("DROP TRIGGER blocked_boot"); err != nil {
				t.Error(err)
			}
		}()
		start := time.Now()
		stop := logger.StartRetention()
		if time.Since(start) != time.Minute || !strings.Contains(buf.String(), "at startup") {
			t.Error("startup did not wait for successful scrub")
		}
		if strings.Contains(buf.String(), "legacyWords") {
			t.Error("startup alarm included content")
		}
		buf.Reset()
		defer stop()
		check("startup")
		seed("-32 days")
		exec("CREATE TRIGGER blocked BEFORE DELETE ON audit_log BEGIN SELECT RAISE(FAIL,'legacyWords'); END")
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		if !strings.Contains(buf.String(), "audit cleanup failed") {
			t.Error("missing daily failure alarm")
		}
		exec("DROP TRIGGER blocked")
		time.Sleep(time.Minute)
		synctest.Wait()
		check("retry")
		seed("-31 days")
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		check("next daily sweep")
		if strings.Contains(buf.String(), "legacyWords") {
			t.Error("alarm included content")
		}
	})
}
