/*
Copyright © 2026 Atom Pi <coder.atompi@gmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
*/

package api

import (
	"net/http"

	"github.com/sre-zone/acapa/internal/ingest"
	"github.com/sre-zone/acapa/internal/store"
)

type API struct {
	store  *store.Store
	ingest *ingest.Service
}

// New creates the JSON API backed by st; uploads and deletions go through the ingest service.
func New(st *store.Store, svc *ingest.Service) *API {
	return &API{store: st, ingest: svc}
}

// Routes returns the handler for the API tree. Every response under /api/, including 404 and 405, is JSON.
func (a *API) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", a.health)
	mux.HandleFunc("GET /api/v1/captures", a.listCaptures)
	mux.HandleFunc("POST /api/v1/captures", a.uploadCapture)
	mux.HandleFunc("GET /api/v1/captures/{id}", a.getCapture)
	mux.HandleFunc("DELETE /api/v1/captures/{id}", a.deleteCapture)
	mux.HandleFunc("GET /api/v1/captures/{id}/packets", a.listPackets)
	mux.HandleFunc("GET /api/v1/captures/{id}/packets/export", a.exportPackets)
	mux.HandleFunc("GET /api/v1/packets/{id}", a.getPacket)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/protocols", a.protocolStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/endpoints", a.endpointStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/conversations", a.conversationStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/timeline", a.timelineStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/protocol-timeline", a.protocolTimelineStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/lengths", a.lengthStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/tcp-events", a.tcpEventsStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/tcp-flags", a.tcpFlagsStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/stats/layers", a.layerStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/conversations", a.trafficConversations)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/endpoints", a.trafficEndpoints)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/services", a.trafficServices)
	mux.HandleFunc("GET /api/v1/captures/{id}/traffic/topology", a.trafficTopology)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/dns", a.appDNS)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/http", a.appHTTP)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/tls", a.appTLS)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/tls/keys", a.appTLSKeys)
	mux.HandleFunc("POST /api/v1/captures/{id}/app/tls/keys", a.importAppTLSKeys)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/app/tls/keys", a.clearAppTLSKeys)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/tls/decrypt", a.appTLSDecrypt)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/http2", a.appHTTP2)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/certs", a.appCerts)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/certs/{sha}/download", a.appCertDownload)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/credentials", a.appCredentials)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/files", a.appFiles)
	mux.HandleFunc("GET /api/v1/captures/{id}/app/files/{sha}/download", a.appFileDownload)
	mux.HandleFunc("GET /api/v1/captures/{id}/flows", a.flows)
	mux.HandleFunc("GET /api/v1/captures/{id}/flows/stream", a.flowStream)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts", a.hostStats)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/arp", a.hostARP)
	mux.HandleFunc("GET /api/v1/captures/{id}/hosts/dhcp", a.hostDHCP)
	mux.HandleFunc("GET /api/v1/captures/{id}/security", a.securityReport)
	mux.HandleFunc("PATCH /api/v1/captures/{id}/security/alerts/{alert_id}", a.securityAlertTriage)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/suppressions", a.securitySuppressions)
	mux.HandleFunc("POST /api/v1/captures/{id}/security/suppressions", a.createSecuritySuppression)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/security/suppressions/{sid}", a.deleteSecuritySuppression)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases", a.securityCases)
	mux.HandleFunc("POST /api/v1/captures/{id}/security/cases", a.createSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases/{case_id}", a.securityCase)
	mux.HandleFunc("DELETE /api/v1/captures/{id}/security/cases/{case_id}", a.deleteSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/cases/{case_id}/export", a.exportSecurityCase)
	mux.HandleFunc("GET /api/v1/captures/{id}/security/audit", a.securityAudit)
	mux.HandleFunc("GET /api/v1/captures/{id}/report", a.captureReport)
	mux.HandleFunc("GET /api/v1/captures/{id}/report/export", a.exportReport)
	mux.HandleFunc("GET /api/v1/captures/{id}/intel", a.intelReport)
	mux.HandleFunc("PATCH /api/v1/captures/{id}/intel/verdicts", a.setIntelVerdict)
	mux.HandleFunc("POST /api/v1/intel/iocs", a.importIntelIocs)
	mux.HandleFunc("DELETE /api/v1/intel/iocs", a.clearIntelIocs)
	mux.HandleFunc("POST /api/v1/intel/allowlist", a.importIntelAllowlist)
	mux.HandleFunc("DELETE /api/v1/intel/allowlist", a.clearIntelAllowlist)
	mux.HandleFunc("POST /api/v1/intel/geoip", a.importIntelGeoIP)
	mux.HandleFunc("POST /api/v1/intel/mmdb", a.importIntelMMDB)
	mux.HandleFunc("DELETE /api/v1/intel/geoip", a.clearIntelGeoIP)

	// Without a method-less twin, a wrong-method request would fall through to the catch-all 404.
	for path, allow := range map[string]string{
		"/api/v1/health":                                        "GET",
		"/api/v1/captures":                                      "GET, POST",
		"/api/v1/captures/{id}":                                 "GET, DELETE",
		"/api/v1/captures/{id}/packets":                         "GET",
		"/api/v1/captures/{id}/packets/export":                  "GET",
		"/api/v1/packets/{id}":                                  "GET",
		"/api/v1/captures/{id}/stats/protocols":                 "GET",
		"/api/v1/captures/{id}/stats/endpoints":                 "GET",
		"/api/v1/captures/{id}/stats/conversations":             "GET",
		"/api/v1/captures/{id}/stats/timeline":                  "GET",
		"/api/v1/captures/{id}/stats/protocol-timeline":         "GET",
		"/api/v1/captures/{id}/stats/lengths":                   "GET",
		"/api/v1/captures/{id}/stats/tcp-events":                "GET",
		"/api/v1/captures/{id}/stats/tcp-flags":                 "GET",
		"/api/v1/captures/{id}/stats/layers":                    "GET",
		"/api/v1/captures/{id}/traffic/conversations":           "GET",
		"/api/v1/captures/{id}/traffic/endpoints":               "GET",
		"/api/v1/captures/{id}/traffic/services":                "GET",
		"/api/v1/captures/{id}/traffic/topology":                "GET",
		"/api/v1/captures/{id}/app/dns":                         "GET",
		"/api/v1/captures/{id}/app/http":                        "GET",
		"/api/v1/captures/{id}/app/tls":                         "GET",
		"/api/v1/captures/{id}/app/tls/keys":                    "GET, POST, DELETE",
		"/api/v1/captures/{id}/app/tls/decrypt":                 "GET",
		"/api/v1/captures/{id}/app/http2":                       "GET",
		"/api/v1/captures/{id}/app/certs":                       "GET",
		"/api/v1/captures/{id}/app/certs/{sha}/download":        "GET",
		"/api/v1/captures/{id}/app/credentials":                 "GET",
		"/api/v1/captures/{id}/app/files":                       "GET",
		"/api/v1/captures/{id}/app/files/{sha}/download":        "GET",
		"/api/v1/captures/{id}/flows":                           "GET",
		"/api/v1/captures/{id}/flows/stream":                    "GET",
		"/api/v1/captures/{id}/hosts":                           "GET",
		"/api/v1/captures/{id}/hosts/arp":                       "GET",
		"/api/v1/captures/{id}/hosts/dhcp":                      "GET",
		"/api/v1/captures/{id}/security":                        "GET",
		"/api/v1/captures/{id}/security/alerts/{alert_id}":      "PATCH",
		"/api/v1/captures/{id}/security/suppressions":           "GET, POST",
		"/api/v1/captures/{id}/security/suppressions/{sid}":     "DELETE",
		"/api/v1/captures/{id}/security/cases":                  "GET, POST",
		"/api/v1/captures/{id}/security/cases/{case_id}":        "GET, DELETE",
		"/api/v1/captures/{id}/security/cases/{case_id}/export": "GET",
		"/api/v1/captures/{id}/security/audit":                  "GET",
		"/api/v1/captures/{id}/report":                          "GET",
		"/api/v1/captures/{id}/report/export":                   "GET",
		"/api/v1/captures/{id}/intel":                           "GET",
		"/api/v1/captures/{id}/intel/verdicts":                  "PATCH",
		"/api/v1/intel/iocs":                                    "POST, DELETE",
		"/api/v1/intel/allowlist":                               "POST, DELETE",
		"/api/v1/intel/geoip":                                   "POST, DELETE",
		"/api/v1/intel/mmdb":                                    "POST",
	} {
		mux.HandleFunc(path, methodNotAllowed(allow))
	}
	mux.HandleFunc("/api/", notFound)
	return chain(mux)
}

// chain applies the middleware every response passes through. Logging sits outside panic recovery so that a panicking request is still logged.
func chain(next http.Handler) http.Handler {
	return requestLogger(recoverPanics(next))
}
