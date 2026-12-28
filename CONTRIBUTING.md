# Contributing to keycage

`keycage` intentionally has zero third-party Go dependencies (`go.mod` contains stdlib only) so any engineer can audit the entire credential boundary quickly.

## Development

```sh
go fmt ./...
go vet ./...
go test -race -v ./...
```

Please keep PRs focused, include regression tests for any policy, parser, SigV4, or sandbox change, and do not introduce external Go module dependencies.
