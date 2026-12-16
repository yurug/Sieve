package api_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/trilitech/Sieve/internal/api"
	"github.com/trilitech/Sieve/internal/connectors/httpproxy"
	"github.com/trilitech/Sieve/internal/roles"
	"github.com/trilitech/Sieve/internal/testing/testenv"
	"github.com/trilitech/Sieve/internal/tokens"
)

type disconnectedWriter struct{ *httptest.ResponseRecorder }

func (disconnectedWriter) FlushError() error { return context.Canceled }

type failedWriter struct{ *httptest.ResponseRecorder }

func (failedWriter) Write([]byte) (int, error) { return 0, context.Canceled }

func TestProxyAudit(t *testing.T) {
	for scenario, result := range map[string]string{"cancel": "bad_request", "timeout": "bad_request", "complete": "proxied", "disconnect": "http_proxy.delivery_failed", "filtered": "http_proxy.delivery_failed"} {
		t.Run(scenario, func(t *testing.T) {
			t.Setenv(httpproxy.EnvHeaderTimeout, "500ms")
			env := testenv.New(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch scenario {
				case "cancel":
					cancel()
				case "timeout":
				default:
					fmt.Fprint(w, "complete")
					return
				}
				<-r.Context().Done()
			}))
			defer target.Close()
			env.Registry.Register(httpproxy.Meta, httpproxy.Factory)
			if err := env.Connections.Add("llm", "http_proxy", "LLM", map[string]any{
				"target_url":         target.URL,
				"auth_header":        "Authorization",
				"auth_value":         "sk-secret",
				"auth_value_scrub":   scenario == "filtered",
				"outbound_allowlist": []string{"127.0.0.0/8"},
			}); err != nil {
				t.Fatal(err)
			}
			role, err := env.Roles.Create("llm-role", []roles.Binding{{ConnectionID: "llm"}})
			if err != nil {
				t.Fatal(err)
			}
			tok, err := env.Tokens.Create(&tokens.CreateRequest{Name: "t", RoleID: role.ID})
			if err != nil {
				t.Fatal(err)
			}
			cedar := fmt.Sprintf(`permit(principal in Sieve::Role::%q, action, resource in Sieve::Connection::"llm");`, role.ID)
			if _, err := env.IAM.CreatePolicy("allow-llm", "", cedar, true); err != nil {
				t.Fatal(err)
			}
			if err := env.Settings.Set("iam_enabled", "true"); err != nil {
				t.Fatal(err)
			}
			router := api.NewRouter(env.Tokens, env.Connections, env.IAM, env.Registry, env.Roles, env.Approval, env.Audit)

			req := httptest.NewRequest(http.MethodGet, "/proxy/llm/search?q=privateWords", nil).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+tok.PlaintextToken)
			out := httptest.NewRecorder()
			if scenario == "disconnect" || scenario == "filtered" {
				func() {
					defer func() {
						if recover() != http.ErrAbortHandler {
							t.Fatal("expected interrupted delivery")
						}
					}()
					var writer http.ResponseWriter = disconnectedWriter{out}
					if scenario == "filtered" {
						writer = failedWriter{out}
					}
					router.Handler().ServeHTTP(writer, req)
				}()
			} else {
				router.Handler().ServeHTTP(out, req)
			}
			if scenario == "filtered" {
				if out.Body.Len() != 0 {
					t.Fatal("failed write delivered bytes")
				}
			} else if scenario == "complete" || scenario == "disconnect" {
				if out.Body.String() != "complete" {
					t.Fatal("upstream answer missing")
				}
			} else if out.Code != 502 || strings.Contains(out.Body.String(), "privateWords") {
				t.Fatal("unexpected proxy error")
			}

			rows, err := env.Audit.List(nil)
			if err != nil || len(rows) != 1 {
				t.Fatal("missing call row")
			}
			row := rows[0]
			if row.ResponseSummary != "" || row.Params != "" || row.Operation != "proxy" || row.PolicyResult != result {
				t.Errorf("unexpected call metadata, query persisted=%t", strings.Contains(row.ResponseSummary, "privateWords"))
			}
		})
	}
}
