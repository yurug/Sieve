package audit

import (
	"log"
	"strings"
	"time"
)

// LogCall keeps attribution and the policy outcome. Both parameter maps and
// error summaries can carry the full request, even on a canceled HTTP call.
// Operator and keyring events use Log or LogTx with their own schemas.
func (l *Logger) LogCall(req LogRequest) error {
	req.Params = nil
	req.ResponseSummary = ""
	if strings.HasPrefix(req.Operation, "proxy:") || strings.ContainsAny(req.Operation, "/?#") {
		req.Operation = "proxy"
	}
	return l.Log(&req)
}

// Scrub in SQLite so old payloads never enter process logs. Repeating this
// on boot covers restores and downgrades without refreshing timestamps.
func (l *Logger) scrubCalls() error {
	_, err := l.db.Exec(`
 UPDATE audit_log SET params=NULL, response_summary=NULL,
 operation=CASE WHEN operation GLOB 'proxy:*' OR operation GLOB '*[/?#]*' THEN 'proxy' ELSE operation END
 WHERE actor_kind='agent' AND NOT (token_id='system' AND connection_id='-')
 AND (params IS NOT NULL OR response_summary IS NOT NULL OR operation GLOB 'proxy:*' OR operation GLOB '*[/?#]*')`)
	return err
}

const retentionRetry = time.Minute

// StartRetention runs before listeners open. Only start the daily timer
// after legacy rows are safe to display. The returned stop joins the worker
// before the caller closes SQLite.
func (l *Logger) StartRetention() func() {
	for {
		if err := l.scrubCalls(); err == nil {
			if _, err = l.Cleanup(30); err == nil {
				break
			}
		}
		log.Print("audit cleanup failed at startup, retry in one minute")
		time.Sleep(retentionRetry)
	}
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(24 * time.Hour)
		defer timer.Stop()
		for {
			select {
			case <-stop:
				return
			case <-timer.C:
				delay := 24 * time.Hour
				if _, err := l.Cleanup(30); err != nil {
					log.Print("audit cleanup failed, retry in one minute")
					delay = retentionRetry
				}
				timer.Reset(delay)
			}
		}
	}()
	return func() { close(stop); <-done }
}
