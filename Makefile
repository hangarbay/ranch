.PHONY: run test integTest vet release

run:
	go run ./cmd/ranch

test:
	go test ./...

integTest:
	go test -tags=integration ./...

vet:
	go vet ./...

release:
	go test ./...
	go build -o dist/ranch ./cmd/ranch
