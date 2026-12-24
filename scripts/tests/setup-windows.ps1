# The thin wrapper delegates boundaries to the shared Go setup implementation.
$ErrorActionPreference = "Stop"
go test -v -count=1 ./internal/setupcmd ./internal/architecture ./internal/acceptance
exit $LASTEXITCODE
