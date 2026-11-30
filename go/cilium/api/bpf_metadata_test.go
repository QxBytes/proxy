package cilium

import (
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

func TestBpfMetadataNamespaceMarkPresenceRoundTrip(t *testing.T) {
	config := &BpfMetadata{
		NetworkNamespace:   "/var/run/netns/workload",
		WorkloadIp:         "10.0.0.1",
		WorkloadIdentity:   1234,
		UpstreamSocketMark: proto.Uint32(0x222),
		ListenerSocketMark: proto.Uint32(0),
		UseNphds:           true,
	}
	wires := []struct {
		name      string
		marshal   func(proto.Message) ([]byte, error)
		unmarshal func([]byte, proto.Message) error
	}{
		{"protobuf", proto.Marshal, proto.Unmarshal},
		{"json", protojson.Marshal, protojson.Unmarshal},
	}
	for _, present := range []bool{true, false} {
		for _, wire := range wires {
			name := wire.name + "/explicit"
			input := proto.Clone(config).(*BpfMetadata)
			if !present {
				name = wire.name + "/omitted"
				input.ListenerSocketMark = nil
				input.UpstreamSocketMark = nil
			}
			t.Run(name, func(t *testing.T) {
				data, err := wire.marshal(input)
				if err != nil {
					t.Fatal(err)
				}
				var decoded BpfMetadata
				if err := wire.unmarshal(data, &decoded); err != nil {
					t.Fatal(err)
				}
				if !proto.Equal(input, &decoded) ||
					(decoded.ListenerSocketMark != nil) != present ||
					(decoded.UpstreamSocketMark != nil) != present {
					t.Fatal("namespace config changed optional mark presence or value")
				}
			})
		}
	}
}
