#!/usr/bin/env bash
set -e

if ! which realpath >/dev/null 2>&1; then
	echo realpath is not installed
	echo run: brew install coreutils
	exit 1
fi

old_pwd=$(pwd)
script_path=$(dirname "$(realpath "$0")")
cd "$script_path"

repo_root=$(git rev-parse --show-toplevel)
# shellcheck source=/dev/null
. "$repo_root/proto-tools.env"

actual_protoc=$(protoc --version | awk '{print $2}')
if [[ "$actual_protoc" != "$PROTOC_VERSION" ]]; then
	echo "ERROR: protoc version $actual_protoc differs from pinned $PROTOC_VERSION" >&2
	echo "Install protoc $PROTOC_VERSION from https://github.com/protocolbuffers/protobuf/releases" >&2
	exit 1
fi

# protoc finds its plugins on PATH: put the pinned ones that go install builds first.
gobin=$(go env GOBIN)
gopath=$(go env GOPATH)
export PATH="${gobin:-${gopath%%:*}/bin}:$PATH"

go install "google.golang.org/protobuf/cmd/protoc-gen-go@${PROTOC_GEN_GO_VERSION}"
go install "google.golang.org/grpc/cmd/protoc-gen-go-grpc@${PROTOC_GEN_GO_GRPC_VERSION}"
go install "github.com/grpc-ecosystem/grpc-gateway/v2/protoc-gen-grpc-gateway@${PROTOC_GEN_GRPC_GATEWAY_VERSION}"
protoc -I ./ ./daemon.proto \
  --go_out=../ \
  --go-grpc_out=../ \
  --grpc-gateway_out=../ \
  --grpc-gateway_opt=generate_unbound_methods=true \
  --experimental_allow_proto3_optional
cd "$old_pwd"
