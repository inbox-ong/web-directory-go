.PHONY: run test vet build check css
run:
	go run ./cmd/server
test:
	go test -race -count=1 ./...
vet:
	go vet ./...
build:
	CGO_ENABLED=0 go build -trimpath -o bin/server ./cmd/server
check:
	test -z "$$(gofmt -l $$(git ls-files -co --exclude-standard '*.go' ))"
	go vet ./...
	go test -race -count=1 ./...
	golangci-lint run
	govulncheck ./...
# Node is only needed to change the look; the generated CSS is committed.
css:
	cd ui && npm ci --no-audit --no-fund && npx @tailwindcss/cli -i app.css -o ../web/static/assets/site.css --minify
