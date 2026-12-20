FARIC ?= ../../fari/bin/faric
ADDR ?= 127.0.0.1:8080
DATA ?=

.PHONY: check generate build run test

check:
	$(FARIC) check theme.fari
	$(FARIC) check console.fari

generate:
	rm -f main.go
	$(FARIC) web -o main.go console.fari

build: generate
	go build -o legatus-console .

test: check
	go test -v .
	go vet .

run: generate
	go run . -addr $(ADDR) $(if $(DATA),-data $(DATA),)
