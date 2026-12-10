.PHONY: build test test-integration test-race proto

PROTO_FILES := \
	v1/generator/proto/audit_log_entry.proto \
	v1/generator/proto/connection_log_entry.proto \
	v1/generator/proto/query_template_config.proto \
	v2/common/proto/audit_log_entry.proto \
	v2/common/proto/anomaly_finding_entry.proto \
	v2/common/proto/model.proto \
	v2/client/proto/experiment.proto \
	v2/client/proto/evaluation.proto \
	v2/training_service/proto/training_service.proto \
	v2/prediction_service/proto/prediction_service.proto

build:
	mkdir -p bin
	CGO_ENABLED=0 go build -o bin/generator ./v1/generator/src
	CGO_ENABLED=0 go build -o bin/training-service ./v2/training_service
	CGO_ENABLED=0 go build -o bin/prediction-service ./v2/prediction_service
	CGO_ENABLED=0 go build -o bin/client ./v2/client

test:
	CGO_ENABLED=0 go test ./v2/... ./v1/generator/...

test-integration:
	CGO_ENABLED=0 MARKOV_E2E_EXTENDED=1 go test ./v2/client -run '^TestMarkovPipeline$$' -count=1 -timeout=12m

test-race:
	CGO_ENABLED=1 MARKOV_E2E_RACE=1 go test -race ./v2/... ./v1/generator/...

proto:
	protoc -I . --go_out=. --go_opt=paths=source_relative \
		--go_opt=default_api_level=API_OPAQUE \
		--go-grpc_out=. --go-grpc_opt=paths=source_relative $(PROTO_FILES)
