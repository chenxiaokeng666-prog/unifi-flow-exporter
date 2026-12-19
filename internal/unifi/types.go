// Package unifi is a small read-only client for the traffic-flows API of a
// UniFi gateway.
package unifi

import (
	"errors"
	"fmt"
	"time"
)

// Config configures a Client.
type Config struct {
	BaseURL            string // e.g. https://192.0.2.1
	PathPrefix         string // "/proxy/network" or ""
	Username, Password string
	APIKey             string // sent in the X-API-KEY header instead of logging in; cannot be combined with Username or Password
	CAFile             string
	ServerName         string        // name the certificate is checked against (and sent as SNI); default: the host of BaseURL
	CertFingerprint    string        // SHA-256 of the leaf certificate in hex (colons, case ignored); replaces chain and name checks
	InsecureSkipVerify bool          // rejected together with CAFile or CertFingerprint
	Timeout            time.Duration // per request, default 30s
}

// Query selects flows. Empty filters are not sent.
type Query struct {
	From, To                                time.Time
	PageNumber, PageSize                    int
	Actions, Risks, Directions, PolicyTypes []string
}

// Page is one page of flows.
type Page struct {
	Flows   []Flow
	HasNext bool
	OrMore  bool
	Total   int
	Skipped int // records dropped because they had no id or no time
}

// Endpoint is a flow source or destination; absent fields are zero.
type Endpoint struct {
	ID, IP, MAC, Region, Subnet              string
	Port                                     int
	ClientName, HostName, ClientOUI          string
	DeviceName, DeviceModel                  string
	NetworkID, NetworkName, ZoneID, ZoneName string
	Domains                                  []string
}

// Policy is a policy that matched a flow.
type Policy struct{ ID, Name, Type, InternalType, IPSCategory string }

// IPS is present only on intrusion-prevention flows (gateway key "ips").
type IPS struct {
	Signature, SignatureClass, CategoryName, Description string
	SignatureID, SessionID                               int64
	RelevantCVE, AffectedProduct, PotentialRisk          string // gateway keys relevant_cve, affected_product, alarm_category_potential_risk
	AdvancedInformation                                  string
	EnhancedDetection                                    bool
}

// Flow is one gateway traffic-flow record.
type Flow struct {
	ID                                     string
	Time, Start, End                       time.Time // UTC, zero when absent
	Action, Risk, Direction, Protocol      string
	Service, App, AppCategory              string
	Count                                  int // 0 when the gateway omits it
	DurationMS, BytesTotal, PacketsTotal   int64
	BytesRx, BytesTx, PacketsRx, PacketsTx int64  // gateway keys traffic_data.bytes_rx ... (rarely present)
	InNetworkID, InNetworkName             string // gateway keys in.network_id, in.network_name
	OutNetworkID, OutNetworkName           string // gateway keys out.network_id, out.network_name
	IPS                                    *IPS
	Source, Destination                    Endpoint
	Policies                               []Policy
}

// ErrAuth means the gateway rejected the credentials or the session.
var ErrAuth = errors.New("unifi: authentication failed")

// APIError is an unexpected HTTP status from the gateway.
type APIError struct {
	Status int
	Body   string // truncated to 512 bytes
	// Msg replaces Body in the message when the status is fine but the answer is
	// not (for example an unrecognised response shape); it reads "with ...". It
	// never holds a body.
	Msg string
}

func (e *APIError) Error() string {
	if e.Msg != "" {
		// No colon after the status: the log sanitiser strips everything after "HTTP nnn:".
		return fmt.Sprintf("unifi: gateway answered HTTP %d %s", e.Status, e.Msg)
	}
	return fmt.Sprintf("unifi: gateway returned HTTP %d: %s", e.Status, e.Body)
}
