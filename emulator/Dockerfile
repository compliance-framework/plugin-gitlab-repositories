# The context is this folder. It has to hold every subset of spec/: harness spec fetch builds the ones that
# are not committed, before the image is built. No step here downloads a specification: --check fails when one is
# missing.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/emulator ./cmd \
	&& /out/emulator --check \
	&& mkdir -p /out/contract /out/creds \
	&& cp -R scope.json spec.lock harness.yaml spec scenarios /out/contract/

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/emulator /emulator
COPY --from=build /out/contract /contract
COPY --from=build --chown=nonroot:nonroot /out/creds /creds
EXPOSE 18090
ENTRYPOINT ["/emulator", "--listen", "0.0.0.0:18090", "--creds-out", "/creds/creds.json"]
