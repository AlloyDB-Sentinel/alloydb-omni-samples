package common_test

import (
	"testing"

	genpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v1/generator/proto"
	auditpb "github.com/GoogleCloudPlatform/alloydb-omni-samples/experimental/anomaly-detection/v2/common/proto"
	"google.golang.org/protobuf/proto"
)

// Generator and reader are separate protobuf packages. This contract must retain
// pgAudit tags 7/8 while carrying synthetic provenance at upstream tags 9/10.
func TestGeneratorReaderWireCompatibility(t *testing.T) {
	source := &genpb.AuditLogEntry{}
	source.SetNormalizedQueryTemplate("UPDATE orders SET status = %v")
	source.SetQueryStatement("UPDATE orders SET status = 'done'")
	source.SetDbUser("service")
	source.SetDbName("example")
	source.SetTimestampMs(123)
	source.SetDatabaseSessionId("session-42")
	source.SetRowsReturned(17)
	source.SetIsGroundTruthAnomalous(true)
	source.SetGroundTruthProfile("independent")
	source.SetGroundTruthSegmentId("chunk-1")
	wire, err := proto.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	reader := &auditpb.AuditLogEntry{}
	if err := proto.Unmarshal(wire, reader); err != nil {
		t.Fatal(err)
	}
	if reader.GetDatabaseSessionId() != "session-42" || reader.GetRowsReturned() != 17 || reader.GetGroundTruthProfile() != "independent" || reader.GetGroundTruthSegmentId() != "chunk-1" {
		t.Fatalf("pgAudit/provenance fields collided: %v", reader)
	}
	again, err := proto.Marshal(reader)
	if err != nil {
		t.Fatal(err)
	}
	restored := &genpb.AuditLogEntry{}
	if err := proto.Unmarshal(again, restored); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(source, restored) {
		t.Fatalf("generator-reader round trip lost fields: %v", restored)
	}
}
