package unifi

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"
)

// The types below tolerate a gateway that omits, re-types or adds fields:
// a value of an unexpected type decodes to the zero value and never fails.

type flexInt int64

func (n *flexInt) UnmarshalJSON(b []byte) error {
	*n = 0
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if json.Unmarshal(b, &s) != nil {
			return nil
		}
		b = []byte(s)
	}
	if v, err := strconv.ParseInt(string(bytes.TrimSpace(b)), 10, 64); err == nil {
		*n = flexInt(v)
	} else if f, err := strconv.ParseFloat(string(bytes.TrimSpace(b)), 64); err == nil {
		*n = flexInt(f)
	}
	return nil
}

type flexString string

func (s *flexString) UnmarshalJSON(b []byte) error {
	*s = ""
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	switch b[0] {
	case '"':
		var v string
		if json.Unmarshal(b, &v) == nil {
			*s = flexString(v)
		}
	case '{', '[', 'n':
	default: // number or bool
		*s = flexString(b)
	}
	return nil
}

type flexBool bool

func (v *flexBool) UnmarshalJSON(b []byte) error {
	*v = false
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if json.Unmarshal(b, &s) != nil {
			return nil
		}
		b = []byte(s)
	}
	if p, err := strconv.ParseBool(string(b)); err == nil {
		*v = flexBool(p)
	}
	return nil
}

// lenient decodes T, leaving the zero value when the JSON has another type.
type lenient[T any] struct{ V T }

func (l *lenient[T]) UnmarshalJSON(b []byte) error {
	var v T
	if json.Unmarshal(b, &v) == nil {
		l.V = v
	}
	return nil
}

type wireEndpoint struct {
	ID          flexString            `json:"id"`
	IP          flexString            `json:"ip"`
	MAC         flexString            `json:"mac"`
	Region      flexString            `json:"region"`
	Subnet      flexString            `json:"subnet"`
	Port        flexInt               `json:"port"`
	ClientName  flexString            `json:"client_name"`
	HostName    flexString            `json:"host_name"`
	ClientOUI   flexString            `json:"client_oui"`
	DeviceName  flexString            `json:"device_name"`
	DeviceModel flexString            `json:"device_model"`
	NetworkID   flexString            `json:"network_id"`
	NetworkName flexString            `json:"network_name"`
	ZoneID      flexString            `json:"zone_id"`
	ZoneName    flexString            `json:"zone_name"`
	Domains     lenient[[]flexString] `json:"domains"`
}

func (e wireEndpoint) endpoint() Endpoint {
	out := Endpoint{
		ID: string(e.ID), IP: string(e.IP), MAC: string(e.MAC), Region: string(e.Region),
		Subnet: string(e.Subnet), Port: int(e.Port), ClientName: string(e.ClientName),
		HostName: string(e.HostName), ClientOUI: string(e.ClientOUI),
		DeviceName: string(e.DeviceName), DeviceModel: string(e.DeviceModel),
		NetworkID: string(e.NetworkID), NetworkName: string(e.NetworkName),
		ZoneID: string(e.ZoneID), ZoneName: string(e.ZoneName),
	}
	for _, d := range e.Domains.V {
		out.Domains = append(out.Domains, string(d))
	}
	return out
}

type wireNetwork struct {
	NetworkID   flexString `json:"network_id"`
	NetworkName flexString `json:"network_name"`
}

type wirePolicy struct {
	ID           flexString `json:"id"`
	Name         flexString `json:"name"`
	Type         flexString `json:"type"`
	InternalType flexString `json:"internal_type"`
	IPSCategory  flexString `json:"ips_category"`
}

type wireIPS struct {
	Signature           flexString `json:"signature"`
	SignatureClass      flexString `json:"signature_class"`
	CategoryName        flexString `json:"category_name"`
	Description         flexString `json:"description"`
	SignatureID         flexInt    `json:"signature_id"`
	SessionID           flexInt    `json:"session_id"`
	RelevantCVE         flexString `json:"relevant_cve"`
	AffectedProduct     flexString `json:"affected_product"`
	PotentialRisk       flexString `json:"alarm_category_potential_risk"`
	AdvancedInformation flexString `json:"advanced_information"`
	EnhancedDetection   flexBool   `json:"enhanced_detection"`
}

type wireFlow struct {
	ID          flexString `json:"id"`
	Time        flexInt    `json:"time"`
	Action      flexString `json:"action"`
	Risk        flexString `json:"risk"`
	Direction   flexString `json:"direction"`
	Protocol    flexString `json:"protocol"`
	Count       flexInt    `json:"count"`
	Service     flexString `json:"service"`
	FlowStart   flexInt    `json:"flow_start_time"`
	FlowEnd     flexInt    `json:"flow_end_time"`
	DurationMS  flexInt    `json:"duration_milliseconds"`
	Application lenient[struct {
		App flexString `json:"app"`
		Cat flexString `json:"cat"`
	}] `json:"application"`
	TrafficData lenient[struct {
		BytesTotal   flexInt `json:"bytes_total"`
		PacketsTotal flexInt `json:"packets_total"`
		BytesRx      flexInt `json:"bytes_rx"`
		BytesTx      flexInt `json:"bytes_tx"`
		PacketsRx    flexInt `json:"packets_rx"`
		PacketsTx    flexInt `json:"packets_tx"`
	}] `json:"traffic_data"`
	In          lenient[wireNetwork]           `json:"in"`
	Out         lenient[wireNetwork]           `json:"out"`
	Source      lenient[wireEndpoint]          `json:"source"`
	Destination lenient[wireEndpoint]          `json:"destination"`
	Policies    lenient[[]lenient[wirePolicy]] `json:"policies"`
	IPS         *lenient[wireIPS]              `json:"ips"`
}

func msTime(ms flexInt) time.Time {
	if ms <= 0 {
		return time.Time{}
	}
	return time.UnixMilli(int64(ms)).UTC()
}

func (w *wireFlow) flow() Flow {
	td := w.TrafficData.V
	f := Flow{
		ID: string(w.ID), Time: msTime(w.Time), Start: msTime(w.FlowStart), End: msTime(w.FlowEnd),
		Action: string(w.Action), Risk: string(w.Risk), Direction: string(w.Direction),
		Protocol: string(w.Protocol), Service: string(w.Service),
		App: string(w.Application.V.App), AppCategory: string(w.Application.V.Cat),
		Count: int(w.Count), DurationMS: int64(w.DurationMS),
		BytesTotal: int64(td.BytesTotal), PacketsTotal: int64(td.PacketsTotal),
		BytesRx: int64(td.BytesRx), BytesTx: int64(td.BytesTx),
		PacketsRx: int64(td.PacketsRx), PacketsTx: int64(td.PacketsTx),
		InNetworkID: string(w.In.V.NetworkID), InNetworkName: string(w.In.V.NetworkName),
		OutNetworkID: string(w.Out.V.NetworkID), OutNetworkName: string(w.Out.V.NetworkName),
		Source: w.Source.V.endpoint(), Destination: w.Destination.V.endpoint(),
	}
	for _, p := range w.Policies.V {
		f.Policies = append(f.Policies, Policy{
			ID: string(p.V.ID), Name: string(p.V.Name), Type: string(p.V.Type),
			InternalType: string(p.V.InternalType), IPSCategory: string(p.V.IPSCategory),
		})
	}
	if w.IPS != nil {
		i := w.IPS.V
		f.IPS = &IPS{
			Signature: string(i.Signature), SignatureClass: string(i.SignatureClass),
			CategoryName: string(i.CategoryName), Description: string(i.Description),
			SignatureID: int64(i.SignatureID), SessionID: int64(i.SessionID),
			RelevantCVE: string(i.RelevantCVE), AffectedProduct: string(i.AffectedProduct),
			PotentialRisk: string(i.PotentialRisk), AdvancedInformation: string(i.AdvancedInformation),
			EnhancedDetection: bool(i.EnhancedDetection),
		}
	}
	return f
}

type wireEnvelope struct {
	Data       lenient[[]json.RawMessage] `json:"data"`
	HasNext    flexBool                   `json:"has_next"`
	OrMore     flexBool                   `json:"or_more"`
	TotalCount flexInt                    `json:"total_element_count"`
}
